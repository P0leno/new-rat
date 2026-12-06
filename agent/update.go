//go:build windows

package agent

// Самообновление: скачать новый exe с сервера, заменить и перезапуститься через паузу.
// Замена по .bat, потому что запущенный exe занят; сама подмена — в applyUpdate
// (ghupdate.go), её же использует обновление с GitHub Releases.

import (
	"context"
	"fmt"
	"time"
)

// doUpdate — загрузка бинаря с C2 и запуск скрипта подмены.
func (a *Agent) doUpdate() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	raw, err := a.client.GetBinaryCtx(ctx, "/api/agent/latest")
	if err != nil {
		return "", err
	}
	if len(raw) < 100_000 {
		return "", fmt.Errorf("короткий бинарь: %d", len(raw))
	}
	return applyUpdate(raw)
}
