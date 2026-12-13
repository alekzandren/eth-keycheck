#include "keycheck/bip32.hpp"

#include "keycheck/sha512.hpp"

#include <cstring>

namespace keycheck {

namespace {

constexpr std::uint32_t kHardenedOffset = 0x80000000U;
constexpr char kMasterSecret[] = "Bitcoin seed";

bool child_key(const secp256k1_context* context,
               const std::array<std::uint8_t, 32>& key,
               const std::array<std::uint8_t, 32>& chain_code,
               std::uint32_t index,
               std::array<std::uint8_t, 32>& out_key,
               std::array<std::uint8_t, 32>& out_chain) {
  std::array<std::uint8_t, 37> data{};
  std::size_t data_size = 0;

  if ((index & kHardenedOffset) != 0U) {
    data[0] = 0x00U;
    std::memcpy(data.data() + 1, key.data(), key.size());
    data_size = 33;
  } else {
    secp256k1_pubkey public_key{};
    if (secp256k1_ec_pubkey_create(context, &public_key, key.data()) != 1) {
      return false;
    }
    std::size_t compressed_size = 33;
    if (secp256k1_ec_pubkey_serialize(context, data.data(), &compressed_size,
                                      &public_key, SECP256K1_EC_COMPRESSED) != 1) {
      return false;
    }
    data_size = compressed_size;
  }

  data[data_size++] = static_cast<std::uint8_t>((index >> 24) & 0xFFU);
  data[data_size++] = static_cast<std::uint8_t>((index >> 16) & 0xFFU);
  data[data_size++] = static_cast<std::uint8_t>((index >> 8) & 0xFFU);
  data[data_size++] = static_cast<std::uint8_t>(index & 0xFFU);

  std::array<std::uint8_t, 64> digest{};
  hmac_sha512(chain_code.data(), chain_code.size(), data.data(), data_size, digest.data());

  std::array<std::uint8_t, 32> tweak{};
  std::memcpy(tweak.data(), digest.data(), tweak.size());

  std::array<std::uint8_t, 32> candidate = key;
  if (secp256k1_ec_seckey_tweak_add(context, candidate.data(), tweak.data()) != 1) {
    return false;
  }

  out_key = candidate;
  std::memcpy(out_chain.data(), digest.data() + 32, out_chain.size());
  return true;
}

} // namespace

std::optional<std::array<std::uint8_t, 32>> derive_path(const secp256k1_context* context,
                                                        const std::array<std::uint8_t, 64>& seed,
                                                        std::string_view path) {
  if (context == nullptr) {
    return std::nullopt;
  }

  std::array<std::uint8_t, 64> digest{};
  hmac_sha512(reinterpret_cast<const std::uint8_t*>(kMasterSecret),
              std::strlen(kMasterSecret), seed.data(), seed.size(), digest.data());

  std::array<std::uint8_t, 32> key{};
  std::array<std::uint8_t, 32> chain_code{};
  std::memcpy(key.data(), digest.data(), key.size());
  std::memcpy(chain_code.data(), digest.data() + 32, chain_code.size());

  if (secp256k1_ec_seckey_verify(context, key.data()) != 1) {
    return std::nullopt;
  }

  if (path.empty()) {
    return key;
  }

  std::size_t pos = 0;
  if (path[pos] == 'm' || path[pos] == 'M') {
    ++pos;
    if (pos < path.size() && path[pos] == '/') {
      ++pos;
    } else if (pos < path.size()) {
      return std::nullopt;
    }
  }

  while (pos < path.size()) {
    std::uint32_t index = 0;
    bool has_digit = false;
    while (pos < path.size() && path[pos] >= '0' && path[pos] <= '9') {
      index = index * 10U + static_cast<std::uint32_t>(path[pos] - '0');
      has_digit = true;
      ++pos;
    }
    if (!has_digit) {
      return std::nullopt;
    }
    if (pos < path.size() && (path[pos] == '\'' || path[pos] == 'h' || path[pos] == 'H')) {
      index |= kHardenedOffset;
      ++pos;
    }

    std::array<std::uint8_t, 32> next_key{};
    std::array<std::uint8_t, 32> next_chain{};
    if (!child_key(context, key, chain_code, index, next_key, next_chain)) {
      return std::nullopt;
    }
    key = next_key;
    chain_code = next_chain;

    if (pos < path.size()) {
      if (path[pos] != '/') {
        return std::nullopt;
      }
      ++pos;
    }
  }

  return key;
}

} // namespace keycheck