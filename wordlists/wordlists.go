// Package wordlists provides the ordered BIP-39 dictionaries.
// Each function returns an independent slice of words in UTF-8 NFKD.
package wordlists

import (
	"hash/crc32"
	"strings"
)

// Check the compiled-in list before exposing it to the caller.
func split(text string, checksum uint32) []string {
	if crc32.ChecksumIEEE([]byte(text)) != checksum {
		panic("wordlists: corrupted built-in word list")
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}
