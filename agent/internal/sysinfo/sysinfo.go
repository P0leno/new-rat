//go:build windows

// Package sysinfo — сведения о машине и текущей директории.
package sysinfo

import (
	"errors"
	"net"
	"os"
	"os/user"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	cwdMu                    sync.Mutex
	cwds                     = map[string]string{}
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
)

func Username() string {
	u, err := user.Current()
	if err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USERNAME")
}

func Hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}

func Chdir(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("empty dir")
	}
	if err := os.Chdir(dir); err != nil {
		return "", err
	}
	return Pwd(""), nil
}

// Pwd возвращает текущую директорию; кэш по агенту пока не нужен.
func Pwd(_ string) string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	return dir
}

type memoryStatus struct {
	Length            uint32
	MemoryLoad        uint32
	TotalPhys         uint64
	AvailPhys         uint64
	TotalPageFile     uint64
	AvailPageFile     uint64
	TotalVirtual      uint64
	AvailVirtual      uint64
	AvailExtendedVirt uint64
}

func Collect() map[string]any {
	h := Hostname()
	ips := make([]string, 0, 2)
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				ips = append(ips, ipn.IP.String())
			}
		}
	}

	var ms memoryStatus
	ms.Length = uint32(unsafe.Sizeof(ms))
	procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	return map[string]any{
		"hostname":  h,
		"username":  Username(),
		"os":        runtime.GOOS + "/" + runtime.GOARCH,
		"cpus":      runtime.NumCPU(),
		"ips":       ips,
		"ram_total": ms.TotalPhys,
		"ram_avail": ms.AvailPhys,
		"domain":    strings.ToUpper(os.Getenv("USERDOMAIN")),
	}
}
