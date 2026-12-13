#include "keycheck/bip39.hpp"

#include "keycheck/sha256.hpp"
#include "keycheck/sha512.hpp"
#include "keycheck/util.hpp"

#include <cstring>
#include <fstream>
#include <stdexcept>

namespace keycheck {

namespace {

constexpr std::uint32_t kIterations = 2048;
constexpr std::string_view kSaltPrefix = "mnemonic";

bool valid_length(std::size_t count) noexcept {
  return count == 12 || count == 15 || count == 18 || count == 21 || count == 24;
}

} // namespace

WordList WordList::load(const std::filesystem::path& path) {
  std::ifstream in(path);
  if (!in) {
    throw std::runtime_error("cannot open BIP39 wordlist: " + path.string());
  }

  WordList list;
  std::string line;
  std::uint32_t position = 0;
  while (std::getline(in, line)) {
    const std::string word = trim(line);
    if (word.empty()) {
      continue;
    }
    if (position >= 2048U) {
      throw std::runtime_error("BIP39 wordlist has more than 2048 entries");
    }
    list.index_.emplace(word, static_cast<std::uint16_t>(position));
    ++position;
  }
  if (position != 2048U) {
    throw std::runtime_error("BIP39 wordlist must contain exactly 2048 entries");
  }
  return list;
}

std::optional<std::uint16_t> WordList::index_of(std::string_view word) const {
  const auto it = index_.find(std::string(word));
  if (it == index_.end()) {
    return std::nullopt;
  }
  return it->second;
}

bool validate_mnemonic(const std::vector<std::string>& words, const WordList& list) {
  if (list.empty() || !valid_length(words.size())) {
    return false;
  }

  std::vector<std::uint8_t> bits;
  bits.reserve(words.size() * 11);

  for (const auto& word : words) {
    const auto index = list.index_of(word);
    if (!index) {
      return false;
    }
    for (int bit = 10; bit >= 0; --bit) {
      bits.push_back(static_cast<std::uint8_t>((*index >> bit) & 1U));
    }
  }

  const std::size_t total_bits = bits.size();
  const std::size_t checksum_bits = total_bits / 33;
  const std::size_t entropy_bits = total_bits - checksum_bits;

  std::vector<std::uint8_t> entropy(entropy_bits / 8, 0);
  for (std::size_t i = 0; i < entropy_bits; ++i) {
    if (bits[i] != 0) {
      entropy[i / 8] |= static_cast<std::uint8_t>(0x80U >> (i % 8));
    }
  }

  const auto digest = sha256(entropy.data(), entropy.size());
  for (std::size_t i = 0; i < checksum_bits; ++i) {
    const std::uint8_t expected = static_cast<std::uint8_t>((digest[i / 8] >> (7 - (i % 8))) & 1U);
    if (bits[entropy_bits + i] != expected) {
      return false;
    }
  }
  return true;
}

std::array<std::uint8_t, 64> mnemonic_to_seed(const std::vector<std::string>& words,
                                              std::string_view passphrase) {
  std::string sentence;
  for (std::size_t i = 0; i < words.size(); ++i) {
    if (i != 0) {
      sentence.push_back(' ');
    }
    sentence.append(words[i]);
  }

  std::string salt(kSaltPrefix);
  salt.append(passphrase);

  std::array<std::uint8_t, 64> seed{};
  pbkdf2_hmac_sha512(reinterpret_cast<const std::uint8_t*>(sentence.data()), sentence.size(),
                     reinterpret_cast<const std::uint8_t*>(salt.data()), salt.size(),
                     kIterations, seed.data());
  return seed;
}

} // namespace keycheck