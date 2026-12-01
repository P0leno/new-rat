//go:build windows

package agent

// Небольшая обфускация конфига на образе: config.dat = nonce(12) + AES-GCM(config.json).
// Ключ вшит в exe (SHA-256 от константы) — не защита, но прячет secret от глаз.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const confSecret = "new-rat/conf/v1/7f3a"

func confKey() [32]byte { return sha256.Sum256([]byte(confSecret)) }

// encryptConfigJSON — результат кладётся в файл .dat.
func encryptConfigJSON(raw []byte) ([]byte, error) {
	k := confKey()
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	// nonce: берём первые байты хэша данных + расчёт (stabильно при одной сборке)
	h := sha256.Sum256(raw)
	copy(nonce, h[:])
	return append(nonce, g.Seal(nil, nonce, raw, nil)...), nil
}

func decryptConfigJSON(dat []byte) ([]byte, error) {
	k := confKey()
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(dat) <= g.NonceSize() {
		return nil, fmt.Errorf("короткий config.dat")
	}
	return g.Open(nil, dat[:g.NonceSize()], dat[g.NonceSize():], nil)
}

// loadConfigFile — json или .dat по содержимому.
func loadConfigFile(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cf Config
	if filepath.Ext(path) == ".dat" {
		plain, derr := decryptConfigJSON(raw)
		if derr != nil {
			return Config{}, derr
		}
		raw = plain
	}
	if err := json.Unmarshal(raw, &cf); err != nil {
		return Config{}, err
	}
	return cf, nil
}

var _ = base64.StdEncoding
