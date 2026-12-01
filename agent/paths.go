//go:build windows

package agent

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"
)

const maxLogBytes = 1 << 20

// appDataDir — %APPDATA%\newrat, создаётся при необходимости.
func appDataDir() (string, error) {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		// запасной вариант для запуска без профиля
		appData = filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Roaming")
	}
	if appData == "" {
		return "", fmt.Errorf("APPDATA не задан")
	}
	dir := filepath.Join(appData, "newrat")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

// configDirs — порядок поиска config.json: exe-dir → APPDATA → ProgramData.
func configDirs() []string {
	dirs := make([]string, 0, 3)
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	if dir, err := appDataDir(); err == nil {
		dirs = append(dirs, dir)
	}
	if pd := os.Getenv("ProgramData"); pd != "" {
		dirs = append(dirs, filepath.Join(pd, "newrat"))
	}
	return dirs
}

// writeFileAtomic пишет через temp-файл и Rename.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// setupLogFile дублирует лог в %APPDATA%\newrat\agent.log (ротация при >1 МиБ).
func setupLogFile() {
	dir, err := appDataDir()
	if err != nil {
		return
	}
	path := filepath.Join(dir, "agent.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxLogBytes {
		_ = os.Remove(path + ".1")
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	log.SetOutput(io.MultiWriter(os.Stderr, f))
	log.Printf("--- start %s %s", Version, time.Now().Format(time.RFC3339))
}
