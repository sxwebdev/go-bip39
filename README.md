# go-bip39

Generate, validate and restore [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
mnemonics in Go 1.27 or later. Use one immutable codec per language. A codec
can be shared by concurrent callers without shared language settings.

## Create a wallet

```go
package wallet

import (
    "github.com/sxwebdev/go-bip39"
    "github.com/sxwebdev/go-bip39/wordlists"
)

func Create(passphrase string) (string, []byte, error) {
    codec, err := bip39.NewCodec(wordlists.English())
    if err != nil {
        return "", nil, err
    }
    entropy, err := bip39.NewEntropy(256)
    if err != nil {
        return "", nil, err
    }
    mnemonic, err := codec.NewMnemonic(entropy)
    if err != nil {
        return "", nil, err
    }
    seed, err := codec.Seed(mnemonic, passphrase)
    if err != nil {
        return "", nil, err
    }
    return mnemonic, seed, nil
}
```

Use 128, 160, 192, 224 or 256 bits for 12, 15, 18, 21 or 24 words respectively.
Keep the mnemonic and passphrase backed up securely. Never log entropy,
mnemonics, passphrases or seeds.

## Restore a wallet

Create the codec with the original language and call `codec.Seed(mnemonic, passphrase)`.
It normalizes both strings to UTF-8 NFKD, checks the word count, dictionary
and checksum, then derives 64 bytes with PBKDF2-HMAC-SHA512 (2048 rounds).
Use an empty string if the wallet has no passphrase. The checksum cannot
detect an incorrect passphrase. Verify a known address before using the wallet.

In Go's FIPS-only mode, PBKDF2 requires a salt of at least 16 bytes. BIP-39
adds the eight-byte prefix `mnemonic`, so `Seed` returns an error if the
normalized passphrase is shorter than eight bytes. Do not pad the passphrase
to avoid the error. That would select a different wallet.

- After NFKD, mnemonic words must have exactly one ASCII space between them.
  Japanese ideographic spaces normalize to ASCII spaces. Extra spaces, tabs
  and line breaks are rejected. Passphrase whitespace is significant.
- `codec.EntropyFromMnemonic` returns the original entropy without the checksum.
  `codec.IsMnemonicValid` uses the same validation. Use `errors.Is` with
  `ErrInvalidMnemonic` and `ErrChecksumIncorrect` to distinguish failures.
- Invalid UTF-8 and unusually long combining sequences that would cause
  Go's Unicode normalizer to insert a grapheme joiner are rejected.
- The built-in lists cover English, simplified and traditional Chinese,
  Czech, French, Italian, Japanese, Korean and Spanish. For custom lists
  verify the word order independently. Words must be distinct after NFKD and
  cannot contain whitespace, control characters (Cc) or format characters (Cf).
  Each word list function returns an independent slice. Construct the codec
  once and reuse it.

When restoring an existing wallet, check how its software handled Unicode.
Inputs that were previously used as raw bytes may produce a different seed
after NFKD normalization.

## Verification

Run `go test -race -shuffle=on ./...` and `go vet ./...`. Tests include
[216 Trezor vectors](testdata/README.md) plus 12 additional English vectors,
reference seeds for every phrase length, fuzz cases for encoding and
decoding, and checks against the ordered word lists from bitcoin/bips.
Use `GODEBUG=fips140=only go test ./...` to check strict FIPS behavior.
Tests run offline after module download.
