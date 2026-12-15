#include <gtest/gtest.h>

#include <string>

#include "keycheck/scanner.hpp"

namespace {

constexpr char kKey[] = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
constexpr char kKeyUpper[] = "4C0883A69102937D6231471B5DBB6204FE5129617082792AE468D01A3F362318";

keycheck::ScanLimits tiny_chunks() {
  keycheck::ScanLimits limits;
  limits.chunk_bytes = 16;
  return limits;
}

} // namespace

TEST(Scanner, FindsKeyWithEquals) {
  const auto result = keycheck::scan_text(std::string("private_key = ") + kKey);
  ASSERT_EQ(result.keys.size(), 1U);
  EXPECT_EQ(result.keys[0], kKey);
}

TEST(Scanner, FindsKeyWithColon) {
  const auto result = keycheck::scan_text(std::string("pk: ") + kKey);
  ASSERT_EQ(result.keys.size(), 1U);
}

TEST(Scanner, StripsHexPrefix) {
  const auto result = keycheck::scan_text(std::string("secret = 0x") + kKey);
  ASSERT_EQ(result.keys.size(), 1U);
  EXPECT_EQ(result.keys[0], kKey);
}

TEST(Scanner, NormalizesCase) {
  const auto result = keycheck::scan_text(std::string("PRIVATE_KEY = ") + kKeyUpper);
  ASSERT_EQ(result.keys.size(), 1U);
  EXPECT_EQ(result.keys[0], kKey);
}

TEST(Scanner, IgnoresKeyWithoutMarker) {
  const auto result = keycheck::scan_text(std::string("just text ") + kKey);
  EXPECT_TRUE(result.keys.empty());
}

TEST(Scanner, IgnoresMarkerWithoutSeparator) {
  const auto result = keycheck::scan_text(std::string("private_key ") + kKey);
  EXPECT_TRUE(result.keys.empty());
}

TEST(Scanner, RejectsWrongLength) {
  EXPECT_TRUE(keycheck::scan_text(std::string("pk = ") + std::string(kKey).substr(1)).keys.empty());
  EXPECT_TRUE(keycheck::scan_text(std::string("pk = ") + kKey + "ab").keys.empty());
}

TEST(Scanner, DeduplicatesKeys) {
  const auto result = keycheck::scan_text(std::string("pk = ") + kKey + "\npk = " + kKey);
  ASSERT_EQ(result.keys.size(), 1U);
}

TEST(Scanner, SurvivesChunkBoundary) {
  std::string text = "pk = ";
  text.append(40, ' ');
  text += kKey;
  const auto result = keycheck::scan_text(text, tiny_chunks());
  ASSERT_EQ(result.keys.size(), 1U);
  EXPECT_EQ(result.keys[0], kKey);
}

TEST(Scanner, SurvivesMarkerInPreviousChunk) {
  std::string text = "private_key =";
  text.append(30, ' ');
  text += kKey;
  const auto result = keycheck::scan_text(text, tiny_chunks());
  ASSERT_EQ(result.keys.size(), 1U);
}

TEST(Scanner, EmitsKeyExactlyOnceAcrossChunks) {
  std::string text(200, ' ');
  text += "pk = ";
  text += kKey;
  text.append(200, ' ');
  const auto result = keycheck::scan_text(text, tiny_chunks());
  ASSERT_EQ(result.keys.size(), 1U);
}

TEST(Scanner, FindsMnemonic) {
  const auto result = keycheck::scan_text(
      "mnemonic = abandon abandon abandon abandon abandon abandon abandon abandon "
      "abandon abandon abandon about");
  ASSERT_EQ(result.mnemonics.size(), 1U);
  EXPECT_EQ(result.mnemonics[0],
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon "
            "abandon abandon about");
}

TEST(Scanner, DropsShortMnemonic) {
  const auto result = keycheck::scan_text("mnemonic = abandon abandon abandon");
  EXPECT_TRUE(result.mnemonics.empty());
}

TEST(Scanner, HandlesBinaryGarbage) {
  std::string text("\x00\xff\x01 pk = ", 10);
  text += kKey;
  const auto result = keycheck::scan_text(text);
  ASSERT_EQ(result.keys.size(), 1U);
}

TEST(Scanner, StreamingMatchesWholeBuffer) {
  std::string text;
  for (int i = 0; i < 40; ++i) {
    text += "private_key = ";
    text += kKey;
    text += "\n";
  }
  const auto streamed = keycheck::scan_text(text, tiny_chunks());
  const auto whole = keycheck::scan_text(text);
  EXPECT_EQ(streamed.keys, whole.keys);
}
