//go:build windows

package agent

// Самообновление: скачать новый exe с сервера, заменить и перезапуститься через паузу.
// Замена по .bat, потому что запущенный exe занят.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// doUpdate — загрузка и запуск скрипта подмены.
func (a *Agent) doUpdate() (string, error) {
	exe, err := selfPath()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	raw, err := a.client.GetBinaryCtx(ctx, "/api/agent/latest")
	if err != nil {
		return "", err
	}
	if len(raw) < 100_000 {
		return "", fmt.Errorf("короткий бинарь: %d", len(raw))
	}
	newPath := exe + ".new"
	if err := os.WriteFile(newPath, raw, 0700); err != nil {
		return "", err
	}
	bat := filepath.Join(filepath.Dir(exe), "upd.bat")
	script := strings.Join([]string{
		"@echo off",
		"timeout /t 3 /nobreak >nul",
		fmt.Sprintf("move /y \"%s\" \"%s\"", newPath, exe),
		fmt.Sprintf("start \"\" \"%s\" -service", exe),
		"del \"%~f0\"",
	}, "\r\n")
	if err := os.WriteFile(bat, []byte(script), 0700); err != nil {
		return "", err
	}
	cmd := exec.Command("cmd", "/C", "start", "/min", "cmd", "/C", bat)
	cmd.SysProcAttr = hiddenAttr()
	if err := cmd.Start(); err != nil {
		return "", err
	}
	return "обновление запущено, перезапуск через 3 с", nil
}
