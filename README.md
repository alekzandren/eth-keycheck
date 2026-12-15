# eth-keycheck

Scans raw text dumps for leaked Ethereum private keys and BIP39 mnemonics, derives the
addresses locally, and reports the ones that currently hold a balance.

![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
<!-- CI badge: add once .github/workflows/build.yml exists
![build](https://github.com/YOURNAME/eth-keycheck/actions/workflows/build.yml/badge.svg)
-->

Paste dumps from old notes, chat exports, config backups and password managers into a file.
`eth-keycheck` pulls out anything that looks like a 32-byte key or a seed phrase, turns it
into an address with libsecp256k1, and asks an EVM node for the balance. Addresses already
checked on that chain are remembered, so re-running over the same dump costs almost nothing.

Everything that touches a private key runs offline. Only addresses leave the machine.

## Features

- Streams the input in fixed-size chunks: constant memory, no regex backtracking, no
  whole-file load, so dump size is not a constraint
- Extracts 64-hex keys (with or without `0x`) sitting next to `private_key`, `secret`,
  `pk`, `mnemonic` and similar markers, separated by `=` or `:`
- Extracts BIP39 mnemonics and derives `m/44'/60'/0'/0/0` (PBKDF2-HMAC-SHA512, 2048 rounds,
  salt `mnemonic`)
- Address derivation via libsecp256k1 + Keccak-256, output in EIP-55 checksummed form
- Deduplicates by key **and** by address, so one wallet appearing five times costs one request
- Global rate limiter shared across all worker threads
- Exponential backoff with jitter on `429` and `5xx`
- Resumable per chain: `processed.txt` stores `chain<TAB>address`, so the same key is
  re-checked on a different chain
- Worker pool, size from config (default 4)
- Chain-agnostic through config: Ethereum, BSC, Polygon, or any JSON-RPC endpoint
- Results to `stdout`, logs to `stderr`, so `> hits.tsv` just works

## Quick start

Requires CMake ≥ 3.24 and a C++20 toolchain. All dependencies are fetched at configure
time; there is nothing to install by hand.

```bash
git clone https://github.com/alekzandren/eth-keycheck.git
cd eth-keycheck
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j
```

Windows:

```bat
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config RelWithDebInfo
```

Run:

```bash
cp config.example.json config.json
./build/keycheck dump.txt config.json > hits.tsv 2> run.log
```

The dump is never loaded whole — it is read in 1 MiB chunks, so a 500 MB file costs the
same memory as a 5 KB one.

Input is free-form text; the scanner does not care about structure:

```
=== notes/old.txt ===
metamask seed: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
private_key = 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318
backup pk: 0x0000000000000000000000000000000000000000000000000000000000000001
```

Output goes to `stdout` as tab-separated `address balance_eth private_key`:

```
0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf	1.0003	0x0000...0001
```

## Configuration

`config.json` is read from `argv[2]`, defaulting to `config.json` next to the binary.
Comments are allowed.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `api_key` | string | `""` | Sent as `Authorization: Bearer`. Empty for public endpoints |
| `chain` | string | `ethereum` | `ethereum`, `bsc` or `polygon`; picks the default RPC |
| `base_url` | string | chain default | Overrides the RPC endpoint. `{api_key}` is substituted |
| `rps` | number | `5.0` | Global request rate limit, all threads combined |
| `min_balance_eth` | number | `0.0` | Only report balances at or above this |
| `threads` | integer | `4` | Worker count |
| `max_retries` | integer | `5` | Retries per address on `429`/`5xx`/transport errors |
| `bip39_passphrase` | string | `""` | Optional BIP39 passphrase |
| `derivation_path` | string | `m/44'/60'/0'/0/0` | Override the derivation path |
| `bip39_wordlist` | path | `bip39-english.txt` | English wordlist is staged next to the binary |
| `processed_file` | path | `processed.txt` | Checked `chain<TAB>address` pairs |
| `hits_file` | path | `hits.tsv` | Appended hits |

The API key is never hardcoded and never appears in the log output.

## How it works

```
dump.txt (streamed, 1 MiB chunks, 96-byte context window)
   │
   ├─ scanner ────── keys, mnemonics (deduped, lowercased)
   │                     │
   │                     └─ BIP39 ── PBKDF2 ── BIP32 ──┐
   │                                                   │
   └─ queue ───────────────────────────────────────────┤
                                                       ▼
                        worker 1..N ── secp256k1 ── Keccak-256 ── address
                                                       │
                                    dedup by address   │
                              skip processed (chain)   │
                                                       ▼
                                   rate limiter ── JSON-RPC eth_getBalance
                                                       │
                                     balance > threshold
                                                       ▼
                                        hits.tsv + stdout
```

Progress is reported to `stderr` every 500 keys.

## Migrating from 1.0

`processed.txt` changed from `address` to `chain<TAB>address`. Lines without a tab are read
as `ethereum`, so an existing file keeps working — nothing to recreate. If you ran 1.0 on a
different chain, those entries will be treated as Ethereum and re-checked once per other
chain.

## Build options

| Option | Default | Meaning |
| --- | --- | --- |
| `KEYCHECK_WERROR` | `ON` | `/WX` on MSVC, `-Werror` on GCC/Clang |
| `KEYCHECK_SANITIZE` | `OFF` | `/fsanitize=address` on MSVC, `-fsanitize=thread` elsewhere |

Warnings are clean at `/W4` and `-Wall -Wextra -Wpedantic -Wshadow`. Third-party headers are
included as system headers and their targets build at default warning level.

ThreadSanitizer needs GCC or Clang — MSVC has no TSan:

```bash
cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE=Debug -DKEYCHECK_SANITIZE=ON \
      -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_C_COMPILER=clang
cmake --build build-tsan -j && ./build-tsan/tests/keycheck_tests
```

## Tests

```bash
ctest --test-dir build --output-on-failure
```

Covered:

- Address derivation for private keys `1` and `2` against known vectors
- EIP-55 checksumming
- BIP39 seed against the official `TREZOR` vector from the reference repo
- Mnemonic checksum, unknown word and wrong word count rejection
- Full mnemonic → `m/44'/60'/0'/0/0` → address chain
- Derivation path determinism
- Scanner: marker and separator detection, `0x` stripping, case normalization,
  deduplication, wrong-length rejection, chunk-boundary survival, binary garbage,
  and streamed-vs-whole-buffer equivalence

## Project layout

```
include/keycheck/   public headers
src/                implementation
tests/              GoogleTest suites
cmake/              helper scripts
```

Modules: `scanner`, `derive`, `balance_client`, `storage`, plus `bip39`/`bip32`,
`keccak`, `sha256`/`sha512`, `rate_limiter` and `pipeline`.

## Limitations

- Native coin balance only — ERC-20 and other tokens are not checked yet
- One request per address; JSON-RPC batching is not implemented yet
- Encrypted formats are not parsed: MetaMask vault JSON and keystore V3 must be decrypted
  before scanning
- English wordlist only; no NFKD normalization, so non-ASCII mnemonics are not supported yet
- Read-only: no transaction building, no nonce checks
- `processed.txt` grows without bound and has no compaction
- `hits.tsv` stores private keys in plaintext — encrypt the directory or move hits out of it
- Public RPC endpoints rate-limit aggressively and sometimes return stale state; use a
  provider with an API key for real workloads
- A failed request does **not** mark the address as processed, so the next run retries it

## Legal

Keys found in a dump may belong to someone else. `eth-keycheck` does not prove ownership —
if the key is not yours, treat any balance as unclaimed until you can move it.

## License

MIT — see [LICENCE](LICENCE).
