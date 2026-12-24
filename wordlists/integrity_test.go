package wordlists

import "testing"

func TestCorruptDictionary(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("corrupted dictionary was accepted")
		}
	}()
	split(english+"extra\n", 0xc1dbd296)
}
