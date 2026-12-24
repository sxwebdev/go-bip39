package bip39_test

import (
	"bytes"
	"crypto/fips140"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/sxwebdev/go-bip39"
	"github.com/sxwebdev/go-bip39/wordlists"
)

func newCodec(t *testing.T, words []string) *bip39.Codec {
	t.Helper()
	c, err := bip39.NewCodec(words)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type seedVector struct {
	Language string `json:"language"`
	Entropy  string `json:"entropy"`
	Mnemonic string `json:"mnemonic"`
	Seed     string `json:"seed"`
}

func loadVectors(t *testing.T, path string) []seedVector {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vectors []seedVector
	if err := json.Unmarshal(data, &vectors, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func TestSeedVectors(t *testing.T) {
	t.Parallel()
	vectors := loadVectors(t, "testdata/trezor.json")
	extra := loadVectors(t, "testdata/english.json")
	if len(vectors) != 216 || len(extra) != 12 {
		t.Fatal("unexpected vector count")
	}
	vectors = append(vectors, extra...)
	lists := map[string][]string{
		"english":             wordlists.English(),
		"chinese_simplified":  wordlists.ChineseSimplified(),
		"chinese_traditional": wordlists.ChineseTraditional(),
		"czech":               wordlists.Czech(),
		"french":              wordlists.French(),
		"italian":             wordlists.Italian(),
		"japanese":            wordlists.Japanese(),
		"korean":              wordlists.Korean(),
		"spanish":             wordlists.Spanish(),
	}
	for lang, list := range lists {
		t.Run(lang, func(t *testing.T) {
			t.Parallel()
			c := newCodec(t, list)
			count := 0
			for i, v := range vectors {
				if v.Language != lang {
					continue
				}
				count++
				entropy, err := hex.DecodeString(v.Entropy)
				if err != nil {
					t.Fatal(err)
				}
				got, err := c.NewMnemonic(entropy)
				if err != nil || got != strings.ReplaceAll(v.Mnemonic, "\u3000", " ") {
					t.Fatalf("vector %d: encode: %v", i, err)
				}
				recovered, err := c.EntropyFromMnemonic(v.Mnemonic)
				if err != nil || !bytes.Equal(recovered, entropy) {
					t.Fatalf("vector %d: decode: %v", i, err)
				}
				seed, err := c.Seed(v.Mnemonic, "TREZOR")
				// The public vectors use TREZOR, a six-byte passphrase. Its
				// salt is too short for strict FIPS mode.
				if fips140.Enforced() {
					if err == nil || seed != nil {
						t.Fatalf("vector %d: expected short salt rejection", i)
					}
					continue
				}
				if err != nil || hex.EncodeToString(seed) != v.Seed {
					t.Fatalf("vector %d: seed: %v", i, err)
				}
			}
			want := 24
			if lang == "english" {
				want += len(extra)
			}
			if count != want {
				t.Fatalf("got %d vectors, want %d", count, want)
			}
		})
	}
}

func TestCodecWordList(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "two words", "one\ttwo", "\xff", "abandon", "ａｂａｎｄｏｎ"} {
		words := wordlists.English()
		words[1] = bad
		if c, err := bip39.NewCodec(words); c != nil || !errors.Is(err, bip39.ErrInvalidWordList) {
			t.Fatalf("bad dictionary accepted: %v", err)
		}
	}
	if _, err := bip39.NewCodec(wordlists.English()[:2047]); !errors.Is(err, bip39.ErrInvalidWordList) {
		t.Fatal(err)
	}
	var empty bip39.Codec
	if _, err := empty.NewMnemonic(make([]byte, 16)); !errors.Is(err, bip39.ErrInvalidWordList) {
		t.Fatal(err)
	}
	if _, err := empty.Seed("", ""); !errors.Is(err, bip39.ErrInvalidWordList) {
		t.Fatal(err)
	}
	list := wordlists.English()
	c := newCodec(t, list)
	list[0] = "changed"
	if m, err := c.NewMnemonic(make([]byte, 16)); err != nil || m != englishPhrase() {
		t.Fatal("caller mutated codec")
	}
}

func englishPhrase() string { return strings.Repeat("abandon ", 11) + "about" }

func TestRejectInvalidInput(t *testing.T) {
	t.Parallel()
	c := newCodec(t, wordlists.English())
	m := englishPhrase()
	for _, tc := range []struct {
		input string
		want  error
	}{
		{"", bip39.ErrInvalidMnemonic},
		{"\xff", bip39.ErrInvalidMnemonic},
		{" " + m, bip39.ErrInvalidMnemonic},
		{m + " ", bip39.ErrInvalidMnemonic},
		{strings.Replace(m, " ", "  ", 1), bip39.ErrInvalidMnemonic},
		{strings.Replace(m, " ", "\t", 1), bip39.ErrInvalidMnemonic},
		{strings.Replace(m, "about", "unknown-word", 1), bip39.ErrInvalidMnemonic},
		{strings.Replace(m, "about", "abandon", 1), bip39.ErrChecksumIncorrect},
	} {
		if c.IsMnemonicValid(tc.input) {
			t.Fatal("unexpected valid phrase")
		}
		seed, err := c.Seed(tc.input, "")
		if seed != nil || !errors.Is(err, tc.want) {
			t.Fatalf("got %v, want %v", err, tc.want)
		}
	}
	if _, err := c.EntropyFromMnemonic("\xff"); !errors.Is(err, bip39.ErrInvalidMnemonic) {
		t.Fatal(err)
	}
	if seed, err := c.Seed(m, "a"+strings.Repeat("\u0301", 31)); seed != nil || !errors.Is(err, bip39.ErrInvalidPassphrase) {
		t.Fatal("unexpected stream-safe conversion")
	}
	if seed, err := c.Seed(m, "\xff"); seed != nil || !errors.Is(err, bip39.ErrInvalidPassphrase) {
		t.Fatal(err)
	}
}

func TestPassphraseNormalization(t *testing.T) {
	t.Parallel()
	c := newCodec(t, wordlists.English())
	m := englishPhrase()
	want, err := c.Seed(m, "test-cafe\u0301")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"test-café", "test-ｃａｆé"} {
		got, err := c.Seed(m, p)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("NFKD passphrase: %v", err)
		}
	}
	spaced, err := c.Seed(m, "test-café ")
	if err != nil || bytes.Equal(spaced, want) {
		t.Fatal("lost significant trailing space")
	}
}

func TestConcurrentLanguages(t *testing.T) {
	t.Parallel()
	en := newCodec(t, wordlists.English())
	es := newCodec(t, wordlists.Spanish())
	data := make([]byte, 16)
	spanish, err := es.NewMnemonic(data)
	if err != nil {
		t.Fatal(err)
	}
	if en.IsMnemonicValid(spanish) || es.IsMnemonicValid(englishPhrase()) {
		t.Fatal("unexpected language")
	}
	var wg sync.WaitGroup
	for codec, phrase := range map[*bip39.Codec]string{en: englishPhrase(), es: spanish} {
		for range 8 {
			wg.Go(func() {
				got, err := codec.NewMnemonic(data)
				if err != nil || got != phrase || !codec.IsMnemonicValid(got) {
					t.Error("inconsistent mnemonic")
					return
				}
				if seed, err := codec.Seed(got, "concurrency"); err != nil || len(seed) != 64 {
					t.Errorf("seed derivation: %v", err)
				}
			})
		}
	}
	wg.Wait()
}

// Run in a separate process with GODEBUG=fips140=only. BIP-39 with an
// empty passphrase has an eight-byte salt, below the FIPS-only minimum.
func TestFIPSOnly(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("requires FIPS-only mode")
	}
	c := newCodec(t, wordlists.English())
	for _, p := range []string{"", "1234567", "１２３４５６７"} {
		if seed, err := c.Seed(englishPhrase(), p); err == nil || seed != nil {
			t.Fatal("expected short salt rejection")
		}
	}
	if seed, err := c.Seed(englishPhrase(), "１２３４５６７８"); err != nil || len(seed) != 64 {
		t.Fatalf("eight-byte normalized passphrase: %v", err)
	}
}

func TestWordListRejectsInvisibleControls(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"\x00", "abandon\x00", "abandon\u200b", "\u202eabout", "\ufeffabandon"} {
		list := wordlists.English()
		list[1] = bad
		if _, err := bip39.NewCodec(list); !errors.Is(err, bip39.ErrInvalidWordList) {
			t.Errorf("accepted word containing control or format characters %q", bad)
		}
	}
}

// Reference values use Python 3 unicodedata.normalize("NFKD", ...)
// and hashlib.pbkdf2_hmac("sha512", ..., 2048) on public test inputs.
// These also exercise 15 and 21 words, absent from the Trezor fixtures.
func TestSeedAllLengths(t *testing.T) {
	t.Parallel()
	c := newCodec(t, wordlists.English())
	const passphrase = "㍍ガバヴァぱばぐゞちぢ十人十色"
	for _, tc := range []struct {
		count      int
		last, seed string
	}{
		{12, "about", "ba553eedefe76e67e2602dc20184c564010859faada929a090dd2c57aacb204ceefd15404ab50ef3e8dbeae5195aeae64b0def4d2eead1cdc728a33ced520ffd"},
		{15, "address", "f2ed5f338c53827e5452b1a25ad34cc083419fe81e67fa24f32bc585a47a2de8529a8ef75a22be064a375db58802b417f0db1cb9a404aed8b8f7774d36e28cf2"},
		{18, "agent", "96672358a3e5a62d9c41afa1b1420de46fbf9ad219dfdda18849747c0f629e054758a4d6ba87cd82d650c531144b522b050d6c5b9555cfea96d2ce3e370d1e35"},
		{21, "admit", "3d5c544448867e0723636d9d624c0e1dc7bc096606d3cdae61d2d5ce2a1be106cd506a68a4f69fc597a7faaf32479955398830293ce1694056c83a89c4f79d8f"},
		{24, "art", "0bdd957c43b3bd28d4199cdff730243c482113ab0562110192fafe931716ac2b3e1c9ea4120cef416d61281fae975de28df23f80d44f3ce39d2583151b4b9b72"},
	} {
		prefix := strings.Repeat("abandon ", tc.count-1)
		want := prefix + tc.last
		got, err := c.NewMnemonic(make([]byte, tc.count/3*4))
		if err != nil || got != want {
			t.Fatalf("%d words: encode: %v", tc.count, err)
		}
		seed, err := c.Seed(want, passphrase)
		if err != nil || hex.EncodeToString(seed) != tc.seed {
			t.Fatalf("%d words: seed: %v", tc.count, err)
		}
		if seed, err := c.Seed(prefix+"abandon", passphrase); !errors.Is(err, bip39.ErrChecksumIncorrect) || seed != nil {
			t.Fatalf("%d words: checksum: %v", tc.count, err)
		}
	}
}

func TestEmptyPassphrase(t *testing.T) {
	t.Parallel()
	c := newCodec(t, wordlists.English())
	seed, err := c.Seed(englishPhrase(), "")
	if fips140.Enforced() {
		if err == nil || seed != nil {
			t.Fatal("expected short salt rejection")
		}
		return
	}
	const want = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
	if err != nil || hex.EncodeToString(seed) != want {
		t.Fatalf("empty passphrase: %v", err)
	}
}

func TestMnemonicLengthBound(t *testing.T) {
	t.Parallel()
	c := newCodec(t, wordlists.English())
	if got, err := c.EntropyFromMnemonic(strings.Repeat("Ｆ", 8192)); got != nil || !errors.Is(err, bip39.ErrInvalidMnemonic) {
		t.Fatal("oversized phrase accepted")
	}
	// A custom list can have longer words than any of the built-in lists.
	// Four-byte compatibility characters normalize to one ASCII letter.
	list := wordlists.English()
	list[0] = strings.Repeat("a", 64)
	custom := newCodec(t, list)
	phrase := strings.Repeat(strings.Repeat("𝐚", 64)+"　", 23) + "art"
	if got, err := custom.EntropyFromMnemonic(phrase); err != nil || !bytes.Equal(got, make([]byte, 32)) {
		t.Fatalf("valid long phrase: %v", err)
	}
}
