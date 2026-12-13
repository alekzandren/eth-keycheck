#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "keycheck/balance_client.hpp"
#include "keycheck/bip32.hpp"
#include "keycheck/bip39.hpp"
#include "keycheck/config.hpp"
#include "keycheck/derive.hpp"
#include "keycheck/extractor.hpp"
#include "keycheck/hex.hpp"
#include "keycheck/pipeline.hpp"
#include "keycheck/rate_limiter.hpp"
#include "keycheck/storage.hpp"
#include "keycheck/util.hpp"

namespace {

std::string read_file(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    throw std::runtime_error("cannot open input file: " + path.string());
  }
  std::ostringstream buffer;
  buffer << input.rdbuf();
  if (input.bad()) {
    throw std::runtime_error("error while reading input file: " + path.string());
  }
  return std::move(buffer).str();
}

void print_usage() {
  std::cerr << "usage: keycheck <dump.txt> [config.json]\n"
               "\n"
               "Reads private keys and BIP39 mnemonics from a text dump, derives\n"
               "Ethereum addresses and prints the ones with a positive balance.\n"
               "Hits go to hits.tsv, already checked addresses to processed.txt.\n";
}

std::vector<std::string> resolve_mnemonics(const std::vector<std::string>& mnemonics,
                                           const keycheck::Config& config,
                                           const keycheck::Deriver& deriver) {
  std::vector<std::string> keys;
  if (mnemonics.empty()) {
    return keys;
  }

  const keycheck::WordList wordlist = keycheck::WordList::load(config.wordlist_path);

  for (const auto& mnemonic : mnemonics) {
    const std::vector<std::string> words = keycheck::split_words(mnemonic);
    std::optional<std::vector<std::string>> accepted;
    for (const std::size_t length : {24U, 21U, 18U, 15U, 12U}) {
      if (words.size() < length) {
        continue;
      }
      std::vector<std::string> prefix(words.begin(),
                                      words.begin() + static_cast<std::ptrdiff_t>(length));
      if (keycheck::validate_mnemonic(prefix, wordlist)) {
        accepted = std::move(prefix);
        break;
      }
    }
    if (!accepted) {
      std::cerr << "[warn] mnemonic rejected (bad words or checksum): " << mnemonic << '\n';
      continue;
    }

    const auto seed = keycheck::mnemonic_to_seed(*accepted, config.bip39_passphrase);
    const auto private_key =
        keycheck::derive_path(deriver.context(), seed, config.derivation_path);
    if (!private_key) {
      std::cerr << "[warn] derivation failed for mnemonic: " << mnemonic << '\n';
      continue;
    }
    keys.push_back(keycheck::hex_encode(private_key->data(), private_key->size()));
  }

  return keys;
}

} // namespace

int main(int argc, char** argv) {
  std::ios::sync_with_stdio(false);

  if (argc < 2 || std::string_view(argv[1]) == "--help" || std::string_view(argv[1]) == "-h") {
    print_usage();
    return argc < 2 ? 2 : 0;
  }

  try {
    const std::filesystem::path input_path = argv[1];
    const std::filesystem::path config_path = (argc > 2) ? argv[2] : "config.json";

    const keycheck::Config config = keycheck::load_config(config_path);
    const std::string text = read_file(input_path);

    keycheck::Deriver deriver;
    keycheck::Extraction extraction = keycheck::extract(text);
    std::cerr << "[info] candidates: " << extraction.keys.size() << " keys, "
              << extraction.mnemonics.size() << " mnemonics\n";

    std::vector<std::string> keys = std::move(extraction.keys);
    const std::vector<std::string> derived =
        resolve_mnemonics(extraction.mnemonics, config, deriver);
    keys.insert(keys.end(), derived.begin(), derived.end());
    std::cerr << "[info] total keys after mnemonic derivation: " << keys.size() << '\n';

    if (keys.empty()) {
      std::cerr << "[info] nothing to check\n";
      return 0;
    }

    keycheck::CurlGlobal curl_global;
    keycheck::RateLimiter limiter(config.rps);
    keycheck::BalanceClient client(config, limiter);
    keycheck::ProcessedStore processed(config.processed_path);
    keycheck::HitWriter writer(config.hits_path);
    std::cerr << "[info] already processed addresses: " << processed.size() << '\n';

    keycheck::Pipeline pipeline(config, deriver, client, processed, writer);
    pipeline.run(keys);

    const auto& stats = pipeline.stats();
    std::cerr << "[done] checked=" << stats.checked.load() << " hits=" << stats.hits.load()
              << " skipped=" << stats.skipped.load() << " errors=" << stats.errors.load()
              << " invalid=" << stats.invalid.load() << " duplicates=" << stats.duplicates.load()
              << '\n';
    return stats.errors.load() == 0 ? 0 : 1;
  } catch (const std::exception& error) {
    std::cerr << "fatal: " << error.what() << '\n';
    return 1;
  }
}
