//go:build windows

package agent

// Проби всех Win32-вызовов для M2 (kernel32/advapi32/shell32).

import "syscall"

var (
	advapi32                   = syscall.NewLazyDLL("advapi32.dll")
	shell32                    = syscall.NewLazyDLL("shell32.dll")
	procOpenProcessToken       = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation    = advapi32.NewProc("GetTokenInformation")
	procCloseHandle            = kernel32.NewProc("CloseHandle")
	procGetFileAttributesW     = kernel32.NewProc("GetFileAttributesW")
	procSetFileAttributesW     = kernel32.NewProc("SetFileAttributesW")
	procShellExecuteW          = shell32.NewProc("ShellExecuteW")
	procLocalFree              = kernel32.NewProc("LocalFree")
	procVirtualProtect         = kernel32.NewProc("VirtualProtect")
	procGetTickCount64         = kernel32.NewProc("GetTickCount64")
	procGetTimeZoneInformation = kernel32.NewProc("GetTimeZoneInformation")
	procRtlGetVersion          = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlGetVersion")
	procWinVerifyTrust         = syscall.NewLazyDLL("wintrust.dll").NewProc("WinVerifyTrust")
	procCreateMutexW           = kernel32.NewProc("CreateMutexW")
	procMessageBoxW            = user32.NewProc("MessageBoxW")
	procGetDiskFreeSpaceEx     = kernel32.NewProc("GetDiskFreeSpaceExW")
	procOpenClipboard          = user32.NewProc("OpenClipboard")
	procCloseClipboard         = user32.NewProc("CloseClipboard")
	procEmptyClipboard         = user32.NewProc("EmptyClipboard")
	procSetClipboardData       = user32.NewProc("SetClipboardData")
	procGlobalAlloc            = kernel32.NewProc("GlobalAlloc")
	procGlobalLock             = kernel32.NewProc("GlobalLock")
	procGlobalUnlock           = kernel32.NewProc("GlobalUnlock")
	procGetKeyboardState       = user32.NewProc("GetKeyboardState")
	procGetKeyboardLayout      = user32.NewProc("GetKeyboardLayout")
	procToUnicodeEx            = user32.NewProc("ToUnicodeEx")
	procSetWindowsHookExW      = user32.NewProc("SetWindowsHookExW")
	procUnhookWindowsHookEx    = user32.NewProc("UnhookWindowsHookEx")
	procCallNextHookEx         = user32.NewProc("CallNextHookEx")
	procGetMessageW            = user32.NewProc("GetMessageW")
	procPostThreadMessageW     = user32.NewProc("PostThreadMessageW")
	procGetCurrentThreadId     = kernel32.NewProc("GetCurrentThreadId")
	procGetKeyState            = user32.NewProc("GetKeyState")
)
