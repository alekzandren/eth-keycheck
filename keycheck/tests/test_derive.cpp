#include <gtest/gtest.h>

#include <array>
#include <string>

#include "keycheck/derive.hpp"
#include "keycheck/hex.hpp"

namespace {

std::array<std::uint8_t, 32> key_from_hex(const std::string& hex) {
  const auto parsed = keycheck::parse_private_key(hex);
  EXPECT_TRUE(parsed.has_value());
  return parsed.value_or(std::array<std::uint8_t, 32>{});
}

} // namespace

TEST(Derive, VectorKeyOne) {
  const keycheck::Deriver deriver;
  const auto address =
      deriver.derive(key_from_hex("0x0000000000000000000000000000000000000000000000000000000000000001"));
  ASSERT_TRUE(address.has_value());
  EXPECT_EQ(address->checksummed, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
  EXPECT_EQ(address->lower, "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf");
}

TEST(Derive, VectorKeyTwo) {
  const keycheck::Deriver deriver;
  const auto address =
      deriver.derive(key_from_hex("0x0000000000000000000000000000000000000000000000000000000000000002"));
  ASSERT_TRUE(address.has_value());
  EXPECT_EQ(address->checksummed, "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF");
}

TEST(Derive, AcceptsHexWithoutPrefix) {
  const keycheck::Deriver deriver;
  const auto address =
      deriver.derive(key_from_hex("0000000000000000000000000000000000000000000000000000000000000001"));
  ASSERT_TRUE(address.has_value());
  EXPECT_EQ(address->checksummed, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
}

TEST(Derive, RejectsZeroKey) {
  const keycheck::Deriver deriver;
  const auto address =
      deriver.derive(key_from_hex("0000000000000000000000000000000000000000000000000000000000000000"));
  EXPECT_FALSE(address.has_value());
}

TEST(Derive, RejectsShortKey) {
  EXPECT_FALSE(keycheck::parse_private_key("0x1234").has_value());
  EXPECT_FALSE(keycheck::parse_private_key("").has_value());
}

TEST(Derive, ChecksumIsStableForKnownAddress) {
  std::array<std::uint8_t, 20> raw{};
  const auto bytes =
      keycheck::hex_decode("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed");
  ASSERT_TRUE(bytes.has_value());
  for (std::size_t i = 0; i < raw.size(); ++i) {
    raw[i] = (*bytes)[i];
  }
  EXPECT_EQ(keycheck::to_checksum_address(raw), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
}