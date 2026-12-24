package bip39_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/sxwebdev/go-bip39"
	"github.com/sxwebdev/go-bip39/wordlists"
	"golang.org/x/text/unicode/norm"
)

func TestEntropyLengths(t *testing.T) {
	t.Parallel()
	c := newCodec(t, wordlists.English())
	for _, bits := range []int{128, 160, 192, 224, 256} {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			t.Parallel()
			entropy, err := bip39.NewEntropy(bits)
			if err != nil || len(entropy) != bits/8 {
				t.Fatalf("entropy length %d: %v", len(entropy), err)
			}
			checkRoundTrip(t, c, entropy)
		})
	}
	for _, bits := range []int{-32, 0, 96, 127, 129, 136, 255, 257, 288} {
		if got, err := bip39.NewEntropy(bits); got != nil || !errors.Is(err, bip39.ErrEntropyLengthInvalid) {
			t.Errorf("invalid entropy size %d: %v", bits, err)
		}
	}
}

func checkRoundTrip(t *testing.T, c *bip39.Codec, entropy []byte) {
	t.Helper()
	m, err := c.NewMnemonic(entropy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(m, " ")+1 != len(entropy)/4*3 || !c.IsMnemonicValid(m) {
		t.Fatal("invalid encoded phrase")
	}
	got, err := c.EntropyFromMnemonic(m)
	if err != nil || !bytes.Equal(got, entropy) {
		t.Fatalf("entropy round trip: %v", err)
	}
}

func TestInvalidPhrases(t *testing.T) {
	t.Parallel()
	c := newCodec(t, wordlists.English())
	cases, err := os.ReadFile("testdata/invalid.txt")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for line := range strings.Lines(string(cases)) {
		count++
		m := strings.TrimRight(line, "\r\n")
		if c.IsMnemonicValid(m) {
			t.Errorf("case %d: accepted invalid phrase", count)
		}
		if seed, err := c.Seed(m, ""); err == nil || seed != nil {
			t.Errorf("case %d: derived a seed", count)
		}
	}
	if count != 16 {
		t.Fatalf("got %d cases, want 16", count)
	}
}

func FuzzMnemonicRoundTrip(f *testing.F) {
	c, err := bip39.NewCodec(wordlists.English())
	if err != nil {
		f.Fatal(err)
	}
	cases, err := os.ReadFile("testdata/leading-zero.txt")
	if err != nil {
		f.Fatal(err)
	}
	for line := range strings.Lines(string(cases)) {
		data, err := hex.DecodeString(strings.TrimRight(line, "\r\n"))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	for _, n := range []int{0, 15, 16, 17, 20, 24, 28, 32, 33} {
		f.Add(make([]byte, n))
		f.Add(bytes.Repeat([]byte{0xff}, n))
	}
	f.Fuzz(func(t *testing.T, entropy []byte) {
		switch len(entropy) {
		case 16, 20, 24, 28, 32:
			checkRoundTrip(t, c, entropy)
		default:
			if m, err := c.NewMnemonic(entropy); m != "" || !errors.Is(err, bip39.ErrEntropyLengthInvalid) {
				t.Fatalf("invalid size %d: %v", len(entropy), err)
			}
		}
	})
}

func FuzzDecodeMnemonic(f *testing.F) {
	c, err := bip39.NewCodec(wordlists.English())
	if err != nil {
		f.Fatal(err)
	}
	for _, m := range []string{"", englishPhrase(), strings.Repeat("abandon ", 11) + "abandon", "\xff", strings.ReplaceAll(englishPhrase(), " ", "\u3000")} {
		f.Add(m)
	}
	f.Fuzz(func(t *testing.T, m string) {
		got, err := c.EntropyFromMnemonic(m)
		if err != nil {
			if got != nil || (!errors.Is(err, bip39.ErrInvalidMnemonic) && !errors.Is(err, bip39.ErrChecksumIncorrect)) {
				t.Fatal("invalid error result")
			}
			return
		}
		canonical, err := c.NewMnemonic(got)
		if err != nil || canonical != norm.NFKD.String(m) {
			t.Fatalf("unexpected canonical phrase: %v", err)
		}
	})
}
