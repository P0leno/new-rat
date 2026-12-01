//go:build windows

package agent

import "testing"

func TestLuhn(t *testing.T) {
	ok := []string{"4111111111111111", "5500005555555559"}
	bad := []string{"4111111111111112", "1234567812345678"}
	for _, s := range ok {
		if !luhn(s) {
			t.Errorf("%s должен проходить", s)
		}
	}
	for _, s := range bad {
		if luhn(s) {
			t.Errorf("%s не должен проходить", s)
		}
	}
}

func TestScanClip(t *testing.T) {
	got := scanClip("password = hunter2\nключ sk-abcdefghijklmnopqrst\nкарта 4111 1111 1111 1111")
	joined := ""
	for _, s := range got {
		joined += s + "|"
	}
	for _, want := range []string{"hunter2", "sk-abcdefghijklmnopqrst", "4111 1111 1111 1111"} {
		if !contains(joined, want) {
			t.Errorf("нет %q в %q", want, joined)
		}
	}
	// не карта — отбрасывается
	for _, s := range scanClip("число 0000 0000 0000 0001") {
		if contains(s, "0000") {
			t.Errorf("ложная карта: %q", s)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
