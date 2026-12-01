//go:build windows

package main

import (
	"log"
	"os"

	"github.com/P0leno/new-rat/agent"
)

func main() {
	log.SetFlags(log.Ltime)
	if err := agent.Run(); err != nil {
		log.Printf("agent stopped: %v", err)
		if os.Getenv("NEWRAT_VERBOSE") != "" {
			os.Exit(1)
		}
	}
}
