//go:build windows

package agent

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

func TestDecryptGCM(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	host := ".example.com"
	block, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(block)
	iv := bytes.Repeat([]byte{1}, 12)
	plain := []byte("secret-cookie")
	sealed := append(append([]byte("v10"), iv...), g.Seal(nil, iv, plain, []byte(host))...)
	if got := decryptValue(sealed, key, host); !bytes.Equal(got, plain) {
		t.Errorf("got %q", got)
	}
	// неверный хост (AAD) — не расшифруется
	if got := decryptValue(sealed, key, "other"); bytes.Equal(got, plain) {
		t.Error("AAD не проверяется")
	}
	// без префикса и без валидного DPAPI — nil
	if got := decryptValue([]byte("plain"), key, host); got != nil {
		t.Errorf("ожидался nil, got %q", got)
	}
}
