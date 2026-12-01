//go:build windows

package main

import (
	"log"
	"os"

	"github.com/P0leno/new-rat/agent"
)

func main() {
	log.SetFlags(log.Ltime)
	defer func() { // GUI-сборка: паника иначе исчезает
		if r := recover(); r != nil {
			log.Printf("panic: %v", r)
		}
	}()
	if len(os.Args) > 1 && (os.Args[1] == "-service" || os.Args[1] == "service") {
		agent.RunAsService() // если не из SCM — сам уйдёт в обычный режим
		return
	}
	if err := agent.Run(); err != nil {
		log.Printf("agent stopped: %v", err)
		if os.Getenv("NEWRAT_VERBOSE") != "" {
			os.Exit(1)
		}
	}
}
