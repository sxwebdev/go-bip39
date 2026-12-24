// Package bip39 generates and validates BIP-39 mnemonics and derives wallet seeds.
// Use NewCodec to bind a word list once and share the codec across goroutines.
package bip39

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	wordBits        = 11
	wordCount       = 1 << wordBits
	minEntropyBytes = 16
	maxEntropyBytes = 32
	entropyStep     = 4
	maxWords        = maxEntropyBytes / entropyStep * 3
)

var (
	// ErrInvalidMnemonic indicates invalid words, separators or length.
	ErrInvalidMnemonic = errors.New("invalid mnemonic")
	// ErrEntropyLengthInvalid indicates an unsupported entropy size.
	ErrEntropyLengthInvalid = errors.New("entropy length must be [128, 256] and a multiple of 32")
	// ErrChecksumIncorrect indicates that the words encode an invalid checksum.
	ErrChecksumIncorrect = errors.New("checksum incorrect")
	// ErrInvalidWordList indicates a malformed dictionary or an uninitialized Codec.
	ErrInvalidWordList = errors.New("invalid BIP-39 word list")
	// ErrInvalidPassphrase indicates invalid UTF-8 or a non-stream-safe passphrase.
	ErrInvalidPassphrase = errors.New("invalid passphrase encoding")
)

// Codec holds an immutable snapshot of one BIP-39 word list.
// It is safe for concurrent use. Construct it with NewCodec.
type Codec struct {
	words            [wordCount]string
	index            map[string]int
	maxMnemonicBytes uint64
}

// NewCodec copies the ordered list and normalizes its words to UTF-8 NFKD.
// It requires 2048 distinct, nonempty words. Whitespace and Unicode control
// and format characters are rejected to keep word boundaries unambiguous.
// The caller must verify the source and order of any custom list.
func NewCodec(list []string) (*Codec, error) {
	if len(list) != wordCount {
		return nil, ErrInvalidWordList
	}
	c := &Codec{index: make(map[string]int, wordCount)}
	longest := 0
	for i, w := range list {
		w, ok := normalize(w)
		if !ok || w == "" || strings.IndexFunc(w, invalidWordRune) >= 0 {
			return nil, ErrInvalidWordList
		}
		if _, exists := c.index[w]; exists {
			return nil, ErrInvalidWordList
		}
		longest = max(longest, utf8.RuneCountInString(w))
		c.words[i] = w
		c.index[w] = i
	}
	// NFKD maps each input rune to at least one output rune. Account for
	// four-byte representations of every word character and separator.
	c.maxMnemonicBytes = (maxWords*uint64(longest) + maxWords - 1) * utf8.UTFMax
	return c, nil
}

func invalidWordRune(r rune) bool {
	return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

func validEntropySize(size int) bool {
	return size >= minEntropyBytes && size <= maxEntropyBytes && size%entropyStep == 0
}

// NewEntropy returns 128, 160, 192, 224 or 256 bits from crypto/rand.
func NewEntropy(bitSize int) ([]byte, error) {
	if bitSize%8 != 0 || !validEntropySize(bitSize/8) {
		return nil, ErrEntropyLengthInvalid
	}
	entropy := make([]byte, bitSize/8)
	rand.Read(entropy)
	return entropy, nil
}

// NewMnemonic encodes entropy as a space-separated NFKD mnemonic.
func (c *Codec) NewMnemonic(entropy []byte) (string, error) {
	if c == nil || c.index == nil {
		return "", ErrInvalidWordList
	}
	if !validEntropySize(len(entropy)) {
		return "", ErrEntropyLengthInvalid
	}

	// Each 32 bits of entropy contributes one checksum bit. The last
	// 11-bit group consumes exactly that prefix of the first digest byte.
	hash := sha256.Sum256(entropy)
	var data [maxEntropyBytes + 1]byte
	copy(data[:], entropy)
	data[len(entropy)] = hash[0]
	words := make([]string, len(entropy)/entropyStep*3)
	var buf uint32
	bits, pos := 0, 0
	for i := range words {
		for bits < wordBits {
			buf = buf<<8 | uint32(data[pos])
			pos++
			bits += 8
		}
		bits -= wordBits
		words[i] = c.words[(buf>>bits)&(wordCount-1)]
	}
	return strings.Join(words, " "), nil
}

// EntropyFromMnemonic normalizes the phrase to NFKD and verifies its checksum.
// After normalization, words must be separated by exactly one ASCII space.
func (c *Codec) EntropyFromMnemonic(mnemonic string) ([]byte, error) {
	_, entropy, err := c.parse(mnemonic)
	return entropy, err
}

// parse returns the exact normalized phrase that passed validation. Never
// include a word or the phrase in an error.
func (c *Codec) parse(mnemonic string) (string, []byte, error) {
	if c == nil || c.index == nil {
		return "", nil, ErrInvalidWordList
	}
	// Reject impossible lengths before allocating a normalized copy.
	if uint64(len(mnemonic)) > c.maxMnemonicBytes {
		return "", nil, ErrInvalidMnemonic
	}
	mnemonic, ok := normalize(mnemonic)
	if !ok {
		return "", nil, ErrInvalidMnemonic
	}
	count := strings.Count(mnemonic, " ") + 1
	if count < 12 || count > maxWords || count%3 != 0 {
		return "", nil, ErrInvalidMnemonic
	}

	// Unpack 11-bit indices until the entropy is full. The remaining
	// count/3 bits are the checksum, including a full byte for 24 words.
	entropy := make([]byte, count/3*entropyStep)
	var buf uint32
	bits, pos := 0, 0
	for w := range strings.SplitSeq(mnemonic, " ") {
		idx, ok := c.index[w]
		if !ok {
			return "", nil, ErrInvalidMnemonic
		}
		buf = buf<<wordBits | uint32(idx)
		bits += wordBits
		for bits >= 8 && pos < len(entropy) {
			bits -= 8
			entropy[pos] = byte(buf >> bits)
			pos++
		}
	}
	hash := sha256.Sum256(entropy)
	if byte(buf&((1<<bits)-1)) != hash[0]>>(8-bits) {
		return "", nil, ErrChecksumIncorrect
	}
	return mnemonic, entropy, nil
}

// IsMnemonicValid reports whether the words, separators and checksum are valid.
func (c *Codec) IsMnemonicValid(mnemonic string) bool {
	_, err := c.EntropyFromMnemonic(mnemonic)
	return err == nil
}

// Seed validates the mnemonic and derives the 64-byte BIP-39 seed.
// Both inputs are normalized to UTF-8 NFKD. Passphrase whitespace is significant.
// Use an empty string for wallets without a passphrase. In FIPS-only mode,
// Go rejects passphrases shorter than eight bytes after normalization.
func (c *Codec) Seed(mnemonic, passphrase string) ([]byte, error) {
	mnemonic, _, err := c.parse(mnemonic)
	if err != nil {
		return nil, err
	}
	passphrase, ok := normalize(passphrase)
	if !ok {
		return nil, ErrInvalidPassphrase
	}
	return pbkdf2.Key(sha512.New, mnemonic, []byte("mnemonic"+passphrase), 2048, sha512.Size)
}

// x/text inserts a grapheme joiner into long runs of combining marks.
// Reject that case instead of silently deriving a different wallet from
// implementations that perform plain Unicode NFKD.
func normalize(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	normalized := norm.NFKD.String(s)
	return normalized, strings.Count(normalized, norm.GraphemeJoiner) == strings.Count(s, norm.GraphemeJoiner)
}
