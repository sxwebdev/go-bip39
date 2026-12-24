package bip39_test

import (
	"fmt"
	"strings"

	"github.com/sxwebdev/go-bip39"
	"github.com/sxwebdev/go-bip39/wordlists"
)

func ExampleCodec_NewMnemonic() {
	codec, err := bip39.NewCodec(wordlists.English())
	if err != nil {
		panic(err)
	}
	entropy, err := bip39.NewEntropy(256)
	if err != nil {
		panic(err)
	}
	mnemonic, err := codec.NewMnemonic(entropy)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(strings.Fields(mnemonic)))
	// Output: 24
}

func ExampleCodec_Seed() {
	codec, err := bip39.NewCodec(wordlists.English())
	if err != nil {
		panic(err)
	}
	// Public BIP-39 test vector.
	const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	seed, err := codec.Seed(mnemonic, "example passphrase")
	if err != nil {
		panic(err)
	}
	fmt.Println(len(seed))
	// Output: 64
}
