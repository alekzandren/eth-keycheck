#include "keycheck/keccak.hpp"

#include <cstring>

namespace keycheck {

namespace {

constexpr std::size_t kRate = 136;

constexpr std::uint64_t kRoundConstants[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
    0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

constexpr unsigned kRotation[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
                                    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};

constexpr unsigned kPermutation[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
                                       15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};

constexpr std::uint64_t rotl(std::uint64_t value, unsigned shift) noexcept {
  return (value << shift) | (value >> (64U - shift));
}

void keccak_f(std::uint64_t state[25]) noexcept {
  for (const std::uint64_t round_constant : kRoundConstants) {
    std::uint64_t column[5];
    for (std::size_t i = 0; i < 5; ++i) {
      column[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
    }
    for (std::size_t i = 0; i < 5; ++i) {
      const std::uint64_t delta = column[(i + 4) % 5] ^ rotl(column[(i + 1) % 5], 1);
      for (std::size_t j = 0; j < 25; j += 5) {
        state[j + i] ^= delta;
      }
    }

    std::uint64_t carry = state[1];
    for (std::size_t i = 0; i < 24; ++i) {
      const std::size_t target = kPermutation[i];
      const std::uint64_t saved = state[target];
      state[target] = rotl(carry, kRotation[i]);
      carry = saved;
    }

    for (std::size_t row = 0; row < 25; row += 5) {
      std::uint64_t lane[5];
      for (std::size_t i = 0; i < 5; ++i) {
        lane[i] = state[row + i];
      }
      for (std::size_t i = 0; i < 5; ++i) {
        state[row + i] = lane[i] ^ ((~lane[(i + 1) % 5]) & lane[(i + 2) % 5]);
      }
    }

    state[0] ^= round_constant;
  }
}

} // namespace

std::array<std::uint8_t, 32> keccak256(const std::uint8_t* data, std::size_t size) {
  std::uint64_t state[25] = {};

  std::uint8_t block[kRate];
  while (size >= kRate) {
    for (std::size_t i = 0; i < kRate; ++i) {
      block[i] = data[i];
    }
    for (std::size_t i = 0; i < kRate / 8; ++i) {
      std::uint64_t lane = 0;
      for (std::size_t b = 0; b < 8; ++b) {
        lane |= static_cast<std::uint64_t>(block[i * 8 + b]) << (8 * b);
      }
      state[i] ^= lane;
    }
    keccak_f(state);
    data += kRate;
    size -= kRate;
  }

  std::memset(block, 0, kRate);
  for (std::size_t i = 0; i < size; ++i) {
    block[i] = data[i];
  }
  block[size] ^= 0x01U;
  block[kRate - 1] ^= 0x80U;
  for (std::size_t i = 0; i < kRate / 8; ++i) {
    std::uint64_t lane = 0;
    for (std::size_t b = 0; b < 8; ++b) {
      lane |= static_cast<std::uint64_t>(block[i * 8 + b]) << (8 * b);
    }
    state[i] ^= lane;
  }
  keccak_f(state);

  std::array<std::uint8_t, 32> digest{};
  for (std::size_t i = 0; i < digest.size(); ++i) {
    digest[i] = static_cast<std::uint8_t>(state[i / 8] >> (8 * (i % 8)));
  }
  return digest;
}

} // namespace keycheck