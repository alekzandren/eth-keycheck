#include <gtest/gtest.h>

#include <array>
#include <filesystem>
#include <string>
#include <vector>

#include "keycheck/bip32.hpp"
#include "keycheck/bip39.hpp"
#include "keycheck/derive.hpp"
#include "keycheck/hex.hpp"
#include "keycheck/util.hpp"

#ifndef KEYCHECK_WORDLIST_PATH
#error "KEYCHECK_WORDLIST_PATH must be defined"
#endif

namespace {

const keycheck::WordList& wordlist() {
  static const keycheck::WordList list =
      keycheck::WordList::load(std::filesystem::path(KEYCHECK_WORDLIST_PATH));
  return list;
}

const std::string& abandon_about() {
  static const std::string value =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  return value;
}

} // namespace

TEST(Bip39, SeedMatchesOfficialTrezorVector) {
  const std::vector<std::string> words = keycheck::split_words(abandon_about());
  ASSERT_TRUE(keycheck::validate_mnemonic(words, wordlist()));

  const auto seed = keycheck::mnemonic_to_seed(words, "TREZOR");
  const std::string hex = keycheck::hex_encode(seed.data(), seed.size());
  EXPECT_EQ(hex,
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
            "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04");
}

TEST(Bip39, RejectsBadChecksum) {
  std::vector<std::string> words = keycheck::split_words(abandon_about());
  ASSERT_FALSE(words.empty());
  words.back() = "abandon";
  EXPECT_FALSE(keycheck::validate_mnemonic(words, wordlist()));
}

TEST(Bip39, RejectsUnknownWord) {
  std::vector<std::string> words = keycheck::split_words(abandon_about());
  ASSERT_FALSE(words.empty());
  words[0] = "notaword";
  EXPECT_FALSE(keycheck::validate_mnemonic(words, wordlist()));
}

TEST(Bip39, RejectsBadWordCount) {
  std::vector<std::string> words = keycheck::split_words(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");
  EXPECT_FALSE(keycheck::validate_mnemonic(words, wordlist()));
}

TEST(Bip39, DerivesExpectedEthereumAddress) {
  const keycheck::Deriver deriver;
  const std::vector<std::string> words = keycheck::split_words(abandon_about());
  ASSERT_TRUE(keycheck::validate_mnemonic(words, wordlist()));

  const auto seed = keycheck::mnemonic_to_seed(words, "");
  const auto private_key = keycheck::derive_path(deriver.context(), seed, "m/44'/60'/0'/0/0");
  ASSERT_TRUE(private_key.has_value());

  const auto address = deriver.derive(*private_key);
  ASSERT_TRUE(address.has_value());
  EXPECT_EQ(address->checksummed, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
}

TEST(Bip39, DerivationPathIsDeterministic) {
  const keycheck::Deriver deriver;
  const std::vector<std::string> words = keycheck::split_words(abandon_about());
  const auto seed = keycheck::mnemonic_to_seed(words, "");

  const auto first = keycheck::derive_path(deriver.context(), seed, "m/44'/60'/0'/0/0");
  const auto second = keycheck::derive_path(deriver.context(), seed, "m/44'/60'/0'/0/0");
  ASSERT_TRUE(first.has_value());
  ASSERT_TRUE(second.has_value());
  EXPECT_EQ(*first, *second);
}