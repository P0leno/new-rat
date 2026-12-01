//go:build windows

package agent

// Проби всех Win32-вызовов для M2 (kernel32/advapi32/shell32).

import "syscall"

var (
	advapi32                = syscall.NewLazyDLL("advapi32.dll")
	shell32                 = syscall.NewLazyDLL("shell32.dll")
	procOpenProcessToken    = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation = advapi32.NewProc("GetTokenInformation")
	procCloseHandle         = kernel32.NewProc("CloseHandle")
	procGetFileAttributesW  = kernel32.NewProc("GetFileAttributesW")
	procSetFileAttributesW  = kernel32.NewProc("SetFileAttributesW")
	procShellExecuteW       = shell32.NewProc("ShellExecuteW")
)
