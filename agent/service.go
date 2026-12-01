//go:build windows

package agent

// M3b: режим настоящей службы — SCM получает статус RUNNING, агент крутится в горутине.
// Без этого `sc start` держит службу в START_PENDING и убивает её по таймауту.

import (
	"syscall"
	"unsafe"
)

const (
	serviceWin32OwnProcess = 0x10
	serviceRunning         = 0x04
	serviceStopped         = 0x01
	serviceAcceptStop      = 0x01
	serviceAcceptShutdown  = 0x04
	serviceControlStop     = 0x01
	serviceControlShutdown = 0x05
	serviceStatusPending   = 0x02
)

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

type serviceTableEntry struct {
	ServiceName *uint16
	ServiceProc uintptr
}

var (
	advapi                            = syscall.NewLazyDLL("advapi32.dll")
	procRegisterServiceCtrlHandlerExW = advapi.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi.NewProc("SetServiceStatus")
	procStartServiceCtrlDispatcherW   = advapi.NewProc("StartServiceCtrlDispatcherW")
	procStartServiceControlDispatcher = advapi.NewProc("StartServiceCtrlDispatcherW")

	svcStatusHandle uintptr
	svcStatus       serviceStatus
	svcStop         chan struct{}
)

func setStatus(state uint32) {
	svcStatus.CurrentState = state
	switch state {
	case serviceRunning:
		svcStatus.ControlsAccepted = serviceAcceptStop | serviceAcceptShutdown
	default:
		svcStatus.ControlsAccepted = 0
	}
	procSetServiceStatus.Call(svcStatusHandle, uintptr(unsafe.Pointer(&svcStatus)))
}

// svcHandler — обработчик STOP/SHUTDOWN от SCM.
func svcHandler(ctrl uint32, _ uintptr, _ uintptr, _ uintptr) uintptr {
	switch ctrl {
	case serviceControlStop, serviceControlShutdown:
		select {
		case <-svcStop:
		default:
			close(svcStop)
		}
		setStatus(serviceStopped)
	}
	return 0
}

// RunAsService — точка входа режима -service; блокируется до остановки SCM.
func RunAsService() {
	name, _ := syscall.UTF16PtrFromString("newrat")
	table := []serviceTableEntry{
		{ServiceName: name, ServiceProc: syscall.NewCallback(serviceMain)},
		{ServiceName: nil, ServiceProc: 0},
	}
	r, _, err := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	// ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063) — запущены не из SCM: обычный режим
	if r == 0 {
		if errno, ok := err.(syscall.Errno); !ok || errno == 1063 {
			_ = Run()
		}
	}
}

// serviceMain — поток SCM: статусы и запуск агента.
func serviceMain(_ uint32, _ uintptr) uintptr {
	h, _, _ := procRegisterServiceCtrlHandlerExW.Call(
		uintptr(unsafe.Pointer(mustUTF16("newrat"))), syscall.NewCallback(svcHandler), 0)
	svcStatusHandle = h
	svcStatus = serviceStatus{ServiceType: serviceWin32OwnProcess, CurrentState: serviceStatusPending, CheckPoint: 1, WaitHint: 3000}
	procSetServiceStatus.Call(svcStatusHandle, uintptr(unsafe.Pointer(&svcStatus)))
	svcStop = make(chan struct{})
	setStatus(serviceRunning)
	go func() {
		_ = Run()
	}()
	<-svcStop
	return 0
}

func mustUTF16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

var _ = procStartServiceControlDispatcher
