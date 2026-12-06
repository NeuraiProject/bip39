# BIP39 Tool

A tool for converting BIP39 mnemonic phrases to addresses and private keys.

## Neurai Network Parameters

Neurai uses specific parameters for its chain and Post-Quantum (PQ) cryptography features.

* **Coin Name**: Neurai
* **Ticker**: XNA
* **BIP44 Coin Type**: `1900`
* **Legacy Derivation Path**: `m/44'/1900'/0'/0`
* **Testnet Legacy Derivation Path**: `m/44'/1'/0'/0`

### Post-Quantum Cryptography (PQ)

Neurai integrates Post-Quantum cryptography for enhanced security.

* **Algorithm**: ML-DSA-44 (Dilithium2)
* **PQ Derivation Path**: `m_pq/100'/1900'/0'/0'/index'`
* **PQ Testnet Derivation Path**: `m_pq/100'/1'/0'/0'/index'`
* **Default PQ Address Template**: `auth_type=0x01`, `witnessScript=OP_TRUE`, commitment = `TaggedHash("NeuraiAuthScript", 0x02 || (0x01 || Hash160(0x05 || pq_pubkey)) || SHA256(OP_TRUE))`
* **Address Format**: Strict AuthScript witness v2 addresses with a 32-byte commitment. Mainnet addresses start with `pq1z...` and testnet addresses start with `tpq1z...` (Bech32m)

### DePIN reception keys (ML-KEM)

ML-KEM (FIPS 203) is the NIST post-quantum key-encapsulation mechanism. ML-DSA-44 signs transactions. ML-KEM lets a sender establish a shared secret with the holder of a public key, so DePIN messages can be encrypted for the owner of an address. The two use separate key pairs: an ML-KEM key cannot sign, and an address signing key cannot be used with ML-KEM.

The tool derives an ML-KEM key pair for each address from the BIP39 seed. Restoring the mnemonic and passphrase restores the same keys. Select a Neurai network under **Coin**, then choose ML-KEM-512, ML-KEM-768 or ML-KEM-1024 under **DePIN reception keys** together with the address and key rotation. The **XNA - Neurai ECDSA + ML-KEM** presets under **Coin** select both at once. Share only the public key. The 64-byte private seed and the expanded private key can decrypt messages, so keep them secret.

```text
salt     = "Neurai/DePIN/" || suite || "/receive/v1"
info     = genesis_hash || destination_id || uint32_be(rotation)
kem_seed = HKDF-SHA512(IKM = bip39_seed, salt, info, L = 64)   # d || z for ML-KEM.KeyGen
```

`genesis_hash` is the network's genesis hash in displayed byte order. `destination_id` is `00 || hash160` for P2PKH, `02 || commitment` for strict PQ and `03 || commitment` for strict ECDSA. `tests/depin-recovery-v1.json` contains recovery vectors for the public `abandon … about` test mnemonic. Run `node test-depin-keys.mjs` to check them.

## Online Version

https://bip39.neurai.org

## Standalone offline version

Download `bip39-standalone.html` from
[Neurai Releses](https://github.com/NeuraiProject/bip39/releases).

Open the file in a browser by double clicking it.

This can be compiled from source using the command `python compile.py`

## Usage

Enter your BIP39 phrase into the 'BIP39 Phrase' field, or press
'Generate Random Phrase'

If required, set the derivation path, although the defaults are quite usable.

See the table for a list of addresses generated from the phrase.

Toggle columns to blank to easily copy/paste a single column of data, eg to
import private keys into a wallet or supply someone with a list of addresses.

The BIP32 keys can be used at [bip32.org](https://bip32.org) if desired.

## Making changes

Please do not make modifications to `bip39-standalone.html`, since they will
be overwritten by `compile.py`.

Make changes in `src/*`.

Changes are applied during release using the command `python compile.py`, so
please do not commit changes to `bip39-standalone.html`

# Tests

Tests depend on

* nodejs
* selenium webdriver - cd /path/to/bip39/tests; npm install
* selenium driver for firefox ([geckodriver](https://github.com/mozilla/geckodriver/releases)) and / or chrome ([chromedriver](https://sites.google.com/a/chromium.org/chromedriver/downloads))
* jasmine - npm install --global jasmine

Before running tests, the site must be served at http://localhost:8000.

```
$ cd /path/to/bip39/src
$ python -m http.server

or for python2
$ python -m SimpleHTTPServer
```

Run tests from the command-line

```
$ cd /path/to/bip39/tests
$ jasmine spec/tests.js
```

# License

This BIP39 tool is released under the terms of the MIT license. See LICENSE for
more information or see https://opensource.org/licenses/MIT.
