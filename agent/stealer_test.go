//go:build windows

package agent

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestHexName(t *testing.T) {
	for _, n := range []string{"0123456789abcdef", "ABCDEFABCDEFABCD"} {
		if !isHexName(n) {
			t.Errorf("%q должен подходить", n)
		}
	}
	for _, n := range []string{"key_datas", "0123", "0123456789abcdeg", "0123456789abcdef0"} {
		if isHexName(n) {
			t.Errorf("%q не должен подходить", n)
		}
	}
}

func TestTdataFilesAndZip(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"key_datas", "0123456789abcdef", "map0", "user_data"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"+n), 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := tdataFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("ожидались 2 файла, got %d: %v", len(files), files)
	}
	data, err := zipTdata(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 2 {
		t.Errorf("в zip %d файлов", len(zr.File))
	}
	// пустой каталог — ошибка
	if _, err := tdataFiles(t.TempDir()); err == nil {
		t.Error("пустой каталог должен дать ошибку")
	}
}
