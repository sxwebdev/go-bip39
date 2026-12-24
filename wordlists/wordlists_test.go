package wordlists_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/sxwebdev/go-bip39/wordlists"
)

// SHA-256 digests of the original newline-terminated UTF-8 files from
// https://github.com/bitcoin/bips/tree/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0039
func TestOfficialWordLists(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		words  []string
		digest string
	}{
		{"chinese_simplified", wordlists.ChineseSimplified(), "5c5942792bd8340cb8b27cd592f1015edf56a8c5b26276ee18a482428e7c5726"},
		{"chinese_traditional", wordlists.ChineseTraditional(), "417b26b3d8500a4ae3d59717d7011952db6fc2fb84b807f3f94ac734e89c1b5f"},
		{"czech", wordlists.Czech(), "7e80e161c3e93d9554c2efb78d4e3cebf8fc727e9c52e03b83b94406bdcc95fc"},
		{"english", wordlists.English(), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"},
		{"french", wordlists.French(), "ebc3959ab7801a1df6bac4fa7d970652f1df76b683cd2f4003c941c63d517e59"},
		{"italian", wordlists.Italian(), "d392c49fdb700a24cd1fceb237c1f65dcc128f6b34a8aacb58b59384b5c648c2"},
		{"japanese", wordlists.Japanese(), "2eed0aef492291e061633d7ad8117f1a2b03eb80a29d0e4e3117ac2528d05ffd"},
		{"korean", wordlists.Korean(), "9e95f86c167de88f450f0aaf89e87f6624a57f973c67b516e338e8e8b8897f60"},
		{"spanish", wordlists.Spanish(), "46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.words) != 2048 {
				t.Fatalf("got %d words, want 2048", len(tc.words))
			}
			digest := sha256.Sum256([]byte(strings.Join(tc.words, "\n") + "\n"))
			if hex.EncodeToString(digest[:]) != tc.digest {
				t.Fatal("word list or word order differs from BIP-39")
			}
		})
	}
}

func TestIndependentLists(t *testing.T) {
	t.Parallel()
	first := wordlists.English()
	first[0] = "changed"
	if wordlists.English()[0] != "abandon" {
		t.Fatal("dictionary mutation leaked to another caller")
	}
}
