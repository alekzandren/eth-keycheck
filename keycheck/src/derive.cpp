#include "keycheck/derive.hpp"

#include "keycheck/hex.hpp"
#include "keycheck/keccak.hpp"
#include "keycheck/util.hpp"

#include <cstring>
#include <stdexcept>

namespace keycheck {

void Secp256k1Deleter::operator()(secp256k1_context* context) const noexcept {
  if (context != nullptr) {
    secp256k1_context_destroy(context);
  }
}

Deriver::Deriver() {
  context_.reset(secp256k1_context_create(SECP256K1_CONTEXT_NONE));
  if (!context_) {
    throw std::runtime_error("secp256k1_context_create failed");
  }
  std::array<std::uint8_t, 32> seed{};
  for (std::size_t i = 0; i < seed.size(); ++i) {
    seed[i] = static_cast<std::uint8_t>((i * 7U + 13U) & 0xFFU);
  }
  if (secp256k1_context_randomize(context_.get(), seed.data()) != 1) {
    throw std::runtime_error("secp256k1_context_randomize failed");
  }
}

std::optional<std::array<std::uint8_t, 32>> parse_private_key(std::string_view hex) {
  if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
    hex.remove_prefix(2);
  }
  if (hex.size() != 64) {
    return std::nullopt;
  }
  const auto decoded = hex_decode(hex);
  if (!decoded || decoded->size() != 32) {
    return std::nullopt;
  }
  std::array<std::uint8_t, 32> out{};
  std::memcpy(out.data(), decoded->data(), out.size());
  return out;
}

std::string to_checksum_address(const std::array<std::uint8_t, 20>& raw) {
  const std::string lower = hex_encode(raw.data(), raw.size());
  const auto hash = keccak256(reinterpret_cast<const std::uint8_t*>(lower.data()), lower.size());

  std::string out;
  out.reserve(42);
  out.append("0x");
  for (std::size_t i = 0; i < lower.size(); ++i) {
    const std::uint8_t nibble = (i % 2 == 0)
                                    ? static_cast<std::uint8_t>(hash[i / 2] >> 4)
                                    : static_cast<std::uint8_t>(hash[i / 2] & 0x0FU);
    char c = lower[i];
    if (c >= 'a' && c <= 'f' && nibble >= 8) {
      c = static_cast<char>(c - 'a' + 'A');
    }
    out.push_back(c);
  }
  return out;
}

std::optional<Address> Deriver::derive(const std::array<std::uint8_t, 32>& private_key) const {
  if (secp256k1_ec_seckey_verify(context_.get(), private_key.data()) != 1) {
    return std::nullopt;
  }

  secp256k1_pubkey public_key{};
  if (secp256k1_ec_pubkey_create(context_.get(), &public_key, private_key.data()) != 1) {
    return std::nullopt;
  }

  std::array<std::uint8_t, 65> serialized{};
  std::size_t serialized_size = serialized.size();
  if (secp256k1_ec_pubkey_serialize(context_.get(), serialized.data(), &serialized_size,
                                    &public_key, SECP256K1_EC_UNCOMPRESSED) != 1) {
    return std::nullopt;
  }
  if (serialized_size != serialized.size()) {
    return std::nullopt;
  }

  const auto hash = keccak256(serialized.data() + 1, 64);

  Address address;
  std::memcpy(address.bytes.data(), hash.data() + 12, address.bytes.size());
  address.lower = "0x" + hex_encode(address.bytes.data(), address.bytes.size());
  address.checksummed = to_checksum_address(address.bytes);
  return address;
}

} // namespace keycheck
