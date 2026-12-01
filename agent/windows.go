//go:build windows

package agent

// Windows-инструменты M1: процессы, соединения, снимок экрана, железо.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/P0leno/new-rat/agent/internal/sysinfo"
)

var (
	user32                     = syscall.NewLazyDLL("user32.dll")
	gdi32                      = syscall.NewLazyDLL("gdi32.dll")
	kernel32                   = syscall.NewLazyDLL("kernel32.dll")
	ntdll                      = syscall.NewLazyDLL("ntdll.dll")
	procEnumWindows            = user32.NewProc("EnumWindows")
	procGetWindowTextW         = user32.NewProc("GetWindowTextW")
	procGetDC                  = user32.NewProc("GetDC")
	procReleaseDC              = user32.NewProc("ReleaseDC")
	procGetSystemMetrics       = user32.NewProc("GetSystemMetrics")
	procCreateCompatibleDC     = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procBitBlt                 = gdi32.NewProc("BitBlt")
	procGetDIBits              = gdi32.NewProc("GetDIBits")
	procDeleteDC               = gdi32.NewProc("DeleteDC")
	procDeleteObject           = gdi32.NewProc("DeleteObject")

	procNtQuerySystemInformation = ntdll.NewProc("NtQuerySystemInformation")
)

// ---------- процессы ----------

type winProc struct {
	PID    uint32
	Parent uint32
	Name   string
	Title  string
}

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

func (s unicodeString) String() string {
	if s.Buffer == nil || s.Length == 0 {
		return ""
	}
	buf := unsafe.Slice(s.Buffer, s.Length/2)
	return syscall.UTF16ToString(buf)
}

func listProcs() ([]winProc, error) {
	var size uint32
	const infoClass = 5 // SystemProcessInformation
	for i := 0; i < 6; i++ {
		buf := make([]byte, size)
		var p uintptr
		if len(buf) > 0 {
			p = uintptr(unsafe.Pointer(&buf[0]))
		}
		var ret uint32
		st, _, _ := procNtQuerySystemInformation.Call(infoClass, p, uintptr(len(buf)), uintptr(unsafe.Pointer(&ret)))
		if uint32(st) == 0xC0000004 { // STATUS_INFO_LENGTH_MISMATCH
			size = ret + 64*1024
			continue
		}
		if uint32(st) != 0 {
			return nil, fmt.Errorf("NtQuerySystemInformation: 0x%x", uint32(st))
		}
		return parseProcs(buf[:ret]), nil
	}
	return nil, fmt.Errorf("не удалось получить размер списка процессов")
}

// Раскладка SYSTEM_PROCESS_INFORMATION (x64): Next 0x00, ImageName 0x38,
// UniqueProcessId 0x50, InheritedFromUniqueProcessId 0x58.
func parseProcs(buf []byte) []winProc {
	out := make([]winProc, 0, 256)
	off := 0
	for {
		if off+0x68 > len(buf) {
			break
		}
		pid := *(*uint32)(unsafe.Pointer(&buf[off+0x50]))
		parent := *(*uint32)(unsafe.Pointer(&buf[off+0x58]))
		next := *(*uint32)(unsafe.Pointer(&buf[off+0x00]))
		name := unicodeString{Length: *(*uint16)(unsafe.Pointer(&buf[off+0x38])), Buffer: *(**uint16)(unsafe.Pointer(&buf[off+0x40]))}
		if pid != 0 {
			out = append(out, winProc{PID: pid, Parent: parent, Name: name.String()})
		}
		if next == 0 {
			break
		}
		off += int(next)
	}
	return out
}

// enumTitles — заголовки окон верхнего уровня по PID.
func enumTitles(procs []winProc) {
	byPID := make(map[uint32]*winProc, len(procs))
	for i := range procs {
		byPID[procs[i].PID] = &procs[i]
	}
	cb := syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		var pid uint32
		user32.NewProc("GetWindowThreadProcessId").Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		p := byPID[pid]
		if p == nil || p.Title != "" {
			return 1
		}
		var b [256]uint16
		if n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&b[0])), 256); n > 0 {
			p.Title = truncRunes(syscall.UTF16ToString(b[:]), 60)
		}
		return 1
	})
	procEnumWindows.Call(cb, 0)
}

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

func processes() ([]map[string]any, error) {
	procs, err := listProcs()
	if err != nil {
		return nil, err
	}
	enumTitles(procs)
	sort.Slice(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })
	out := make([]map[string]any, 0, len(procs))
	for _, p := range procs {
		out = append(out, map[string]any{"pid": p.PID, "ppid": p.Parent, "name": p.Name, "title": p.Title})
	}
	if len(out) > 300 {
		out = out[:300]
	}
	return out, nil
}

func killPid(arg string) (string, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(arg))
	if err != nil || pid <= 0 {
		return "", fmt.Errorf("kill: нужен PID")
	}
	cmd := exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/F")
	cmd.SysProcAttr = hiddenAttr()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return truncRunes(strings.TrimSpace(string(out)), 300), fmt.Errorf("taskkill %d: %w", pid, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// ---------- соединения ----------

// GetExtendedTcpTable (iphlpapi) с классом AF_INET и TCP_TABLE_OWNER_PID_ALL.
var procGetExtendedTcpTable = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32 // сетевой порядок в младших 16 битах
	RemoteAddr uint32
	RemotePort uint32
	PID        uint32
}

// netstat — активные TCP-соединения с PID (без IPv6).
func netstat() ([]map[string]any, error) {
	const (
		afInet    = 2
		tblClass  = 5 // TCP_TABLE_OWNER_PID_ALL
		errInsuff = 122
	)
	var size uint32
	var buf []byte
	for i := 0; i < 8; i++ {
		buf = make([]byte, size)
		var p uintptr
		if len(buf) > 0 {
			p = uintptr(unsafe.Pointer(&buf[0]))
		}
		st, _, _ := procGetExtendedTcpTable.Call(p, uintptr(unsafe.Pointer(&size)), 0, afInet, tblClass, 0)
		if uint32(st) == errInsuff {
			size += 64 * 1024
			continue
		}
		if st != 0 {
			return nil, fmt.Errorf("GetExtendedTcpTable: %d", st)
		}
		return parseTCPTable(buf[:size]), nil
	}
	return nil, fmt.Errorf("не удалось получить размер таблицы соединений")
}

func parseTCPTable(buf []byte) []map[string]any {
	if len(buf) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf[:4]))
	out := make([]map[string]any, 0, n)
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	for i := 0; i < n; i++ {
		off := 4 + i*rowSize
		if off+rowSize > len(buf) {
			break
		}
		r := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[off]))
		out = append(out, map[string]any{
			"laddr": fmt.Sprintf("%s:%d", ipFromLE(r.LocalAddr), ntohs(uint16(r.LocalPort))),
			"raddr": fmt.Sprintf("%s:%d", ipFromLE(r.RemoteAddr), ntohs(uint16(r.RemotePort))),
			"state": tcpState[r.State],
			"pid":   r.PID,
		})
	}
	return out
}

func ipFromLE(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func ntohs(v uint16) uint16 { return v>>8 | v<<8 }

var tcpState = map[uint32]string{1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RCVD", 4: "FIN_WAIT1", 5: "FIN_WAIT2",
	6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN", 11: "CLOSING", 12: "DELETE_TCB"}

// ---------- скриншот ----------

func screenshot() (map[string]any, error) {
	// весь виртуальный рабочий стол (все мониторы), а не только основной
	const (
		smXVirtualScreen, smYVirtualScreen   = 76, 77
		smCXVirtualScreen, smCYVirtualScreen = 78, 79
	)
	x, _, _ := procGetSystemMetrics.Call(smXVirtualScreen)
	y, _, _ := procGetSystemMetrics.Call(smYVirtualScreen)
	w, _, _ := procGetSystemMetrics.Call(smCXVirtualScreen)
	h, _, _ := procGetSystemMetrics.Call(smCYVirtualScreen)
	if w == 0 || h == 0 {
		return nil, fmt.Errorf("нет активного экрана")
	}
	sx, sy := int32(x), int32(y)
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return nil, fmt.Errorf("GetDC")
	}
	defer procReleaseDC.Call(0, hdc)
	memDC, _, _ := procCreateCompatibleDC.Call(hdc)
	if memDC == 0 {
		return nil, fmt.Errorf("CreateCompatibleDC")
	}
	defer procDeleteDC.Call(memDC)
	bmp, _, _ := procCreateCompatibleBitmap.Call(hdc, w, h)
	if bmp == 0 {
		return nil, fmt.Errorf("CreateCompatibleBitmap")
	}
	defer procDeleteObject.Call(bmp)
	old, _, _ := procSelectObject.Call(memDC, bmp)
	defer procSelectObject.Call(memDC, old)
	const srcCopy = 0xCC0020
	if r, _, err := procBitBlt.Call(memDC, 0, 0, w, h, hdc, uintptr(int(sx)), uintptr(int(sy)), srcCopy); r == 0 {
		return nil, fmt.Errorf("BitBlt: %v", err)
	}

	// GetDIBits: BITMAPINFOHEADER + одна запись палитры (для 32bpp обязательна)
	type bitmapInfoHeader struct {
		Size                         uint32
		Width, Height                int32
		Planes                       uint16
		BitCount                     uint16
		Compression                  uint32
		SizeImage                    uint32
		XPelsPerMeter, YPelsPerMeter int32
		ClrUsed, ClrImportant        uint32
	}
	var bi struct {
		hdr        bitmapInfoHeader
		r, g, b, a uint32
	}
	bi.hdr = bitmapInfoHeader{Size: uint32(unsafe.Sizeof(bitmapInfoHeader{})), Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
	sw, sh := uintptr(w), uintptr(h)
	pixels := make([]byte, int(sw)*int(sh)*4)
	if r, _, err := procGetDIBits.Call(memDC, bmp, 0, sh, uintptr(unsafe.Pointer(&pixels[0])), uintptr(unsafe.Pointer(&bi)), 0); r == 0 {
		return nil, fmt.Errorf("GetDIBits: %v", err)
	}

	dw, dh := uintptr(max(320, min(w, 2560))), uintptr(max(200, min(h, 2560)))
	img := image.NewRGBA(image.Rect(0, 0, int(dw), int(dh)))
	// nearest-даунскейл: для 4K не гоняем полный размер
	for y := uintptr(0); y < dh; y++ {
		sy := y * sh / dh
		for x := uintptr(0); x < dw; x++ {
			sx := x * sw / dw
			si := (sy*sw + sx) * 4
			di := (y*dw + x) * 4
			img.Pix[di] = pixels[si+2]
			img.Pix[di+1] = pixels[si+1]
			img.Pix[di+2] = pixels[si]
			img.Pix[di+3] = 255
		}
	}
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := enc.Encode(&buf, img); err != nil {
		return nil, err
	}
	name, out := "screen.png", buf.Bytes()
	if len(out) > 2<<20 { // тяжёлый PNG — в JPEG
		var j bytes.Buffer
		if err := jpeg.Encode(&j, img, &jpeg.Options{Quality: 72}); err == nil && j.Len() < len(out) {
			name, out = "screen.jpg", j.Bytes()
		}
	}
	return map[string]any{"name": name, "w": dw, "h": dh, "size": len(out), "data": out}, nil
}

// shot — снимок частями: строки (<8 МиБ base64) шлются отдельными задачами и склеиваются сервером.
func shotParts() ([]string, error) {
	shot, err := screenshot()
	if err != nil {
		return nil, err
	}
	raw := shot["data"].([]byte)
	const part = 4 << 20
	parts := make([]string, 0, 1+len(raw)/part)
	meta, _ := json.Marshal(map[string]any{"name": shot["name"], "w": shot["w"], "h": shot["h"], "size": shot["size"]})
	parts = append(parts, string(meta))
	for i := 0; i < len(raw); i += part {
		end := i + part
		if end > len(raw) {
			end = len(raw)
		}
		parts = append(parts, base64.StdEncoding.EncodeToString(raw[i:end]))
	}
	return parts, nil
}

// ---------- железо ----------

func hardware() (map[string]any, error) {
	info := sysinfo.Collect()
	if v := osVersion(); v != "" {
		info["os_version"] = v
	}
	if up, err := uptimeDump(); err == nil {
		for k, v := range up {
			info[k] = v
		}
	}
	info["disks"] = disks()
	for k, v := range hwExtras() {
		info[k] = v
	}
	return info, nil
}

func disks() []string {
	// перебор букв дисков без отдельной DLL: GetLogicalDrives
	k, _, _ := kernel32.NewProc("GetLogicalDrives").Call()
	var out []string
	for i := 0; i < 26; i++ {
		if k&(1<<i) != 0 {
			out = append(out, string(rune('A'+i))+":")
		}
	}
	return out
}

// osInfo — версия ОС (RtlGetVersion — честная, в отличие от GetVersionEx), аптайм, TZ.
type osVersionInfoExW struct {
	Size                               uint32
	Major, Minor, Build, Platform      uint32
	CSD                                [128]uint16
	ServicePackMajor, ServicePackMinor uint16
	SuiteMask, ProductType             uint16
	Reserved                           byte
}

func uptimeDump() (map[string]any, error) {
	ok, _, _ := procGetTickCount64.Call()
	var tzi struct{ Bias, StdBias, DstBias int32 }
	_, _ = getTimeZone(&tzi)
	return map[string]any{"uptime_sec": uint64(ok / 1000), "tz_bias_min": tzi.Bias}, nil
}

func getTimeZone(tzi *struct{ Bias, StdBias, DstBias int32 }) (uint32, error) {
	r, _, err := procGetTimeZoneInformation.Call(uintptr(unsafe.Pointer(tzi)))
	return uint32(r), err
}

func osVersion() string {
	var v osVersionInfoExW
	v.Size = uint32(unsafe.Sizeof(v))
	if r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&v))); r != 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Build)
}

// wmicLines — строки вывода wmic по полю (пусто при ошибке).
func wmicLines(class, field string) []string {
	cmd := exec.Command("wmic", class, "get", field, "/format:list")
	cmd.SysProcAttr = hiddenAttr()
	var buf bytes.Buffer
	cmd.Stdout = &buf
	if err := cmd.Run(); err != nil {
		return psLines(class, field)
	}
	var out []string
	for _, line := range strings.Split(buf.String(), "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		line = strings.TrimPrefix(line, field+"=")
		if line != "" && line != field {
			out = append(out, truncRunes(line, 120))
		}
	}
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

// hwExtras — видеокарты, серийники (через wmic; есть на Win10/11).
func hwExtras() map[string]any {
	res := map[string]any{}
	if gpu := wmicLines("win32_VideoController", "Name"); len(gpu) > 0 {
		res["gpu"] = gpu
	}
	if sn := wmicLines("win32_BIOS", "SerialNumber"); len(sn) > 0 {
		res["bios_serial"] = sn[0]
	}
	if cs := wmicLines("win32_ComputerSystem", "Model"); len(cs) > 0 {
		res["model"] = cs[0]
	}
	if vol := wmicLines("win32_LogicalDisk", "VolumeSerialNumber"); len(vol) > 0 {
		res["volume_serials"] = vol
	}
	return res
}

// signatureInfo — подписан ли наш exe (Authenticode): 0 = да, иначе код.
type winTrustFileInfo struct {
	Size      uint32
	FilePath  *uint16
	File      uintptr
	MemberTag *uint16
	Member    uintptr
}

func signatureInfo() (map[string]any, error) {
	exe, err := selfPath()
	if err != nil {
		return nil, err
	}
	p, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	fi := winTrustFileInfo{Size: uint32(unsafe.Sizeof(winTrustFileInfo{})), FilePath: p}
	var action [16]byte
	guid := [16]byte{0x00, 0xA4, 0xC4, 0x0E, 0x94, 0x7E, 0x1B, 0x4A, 0xC8, 0x54, 0x9D, 0x7E, 0xFC, 0x8D, 0x45, 0x8B}
	copy(action[:], guid[:])
	r, _, callErr := procWinVerifyTrust.Call(0xFFFFFFFF, uintptr(unsafe.Pointer(&action[0])), uintptr(unsafe.Pointer(&fi)))
	return map[string]any{"signed": r == 0, "code": int32(r), "err": fmt.Sprint(callErr)}, nil
}

// showBox — MessageBoxW; текст из задачи.
func showBox(text string) (string, error) {
	t := truncRunes(strings.TrimSpace(text), 1000)
	if t == "" {
		t = "new-rat"
	}
	tp, err := syscall.UTF16PtrFromString(t)
	if err != nil {
		return "", err
	}
	cp, _ := syscall.UTF16PtrFromString("new-rat")
	const mbOk, mbIconInfo, mbTopmost = 0x0, 0x40, 0x1000
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(tp)), uintptr(unsafe.Pointer(cp)), mbOk|mbIconInfo|mbTopmost)
	return "окно показано", nil
}

// power — sleep|hibernate|reboot|shutdown|lock.
func power(action string) (string, error) {
	var cmd *exec.Cmd
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "sleep":
		cmd = exec.Command("rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0")
	case "hibernate":
		cmd = exec.Command("shutdown", "/h")
	case "reboot":
		cmd = exec.Command("shutdown", "/r", "/t", "5")
	case "shutdown":
		cmd = exec.Command("shutdown", "/s", "/t", "5")
	case "lock":
		cmd = exec.Command("rundll32.exe", "user32.dll,LockWorkStation")
	default:
		return "", fmt.Errorf("питание: sleep|hibernate|reboot|shutdown|lock")
	}
	cmd.SysProcAttr = hiddenAttr()
	if err := cmd.Start(); err != nil {
		return "", err
	}
	return "выполнено: " + action, nil
}

// findFiles — поиск по маске: {"dir","mask","depth"} (glob, глубина ≤4, лимит 400).
func findFiles(args string) ([]map[string]any, error) {
	var req struct {
		Dir   string `json:"dir"`
		Mask  string `json:"mask"`
		Depth int    `json:"depth"`
	}
	if err := json.Unmarshal([]byte(args), &req); err != nil || req.Mask == "" {
		return nil, fmt.Errorf("find: ожидалось {dir,mask,depth}")
	}
	if req.Dir == "" {
		req.Dir = "."
	}
	if req.Depth <= 0 || req.Depth > 4 {
		req.Depth = 2
	}
	out := make([]map[string]any, 0, 64)
	base := strings.Count(filepath.Clean(req.Dir), string(filepath.Separator))
	_ = filepath.Walk(req.Dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi == nil {
			return nil
		}
		if fi.IsDir() {
			if strings.Count(p, string(filepath.Separator))-base >= req.Depth {
				return filepath.SkipDir
			}
			return nil
		}
		if ok, _ := filepath.Match(req.Mask, strings.ToLower(fi.Name())); ok ||
			(strings.HasPrefix(req.Mask, "*") && strings.Contains(strings.ToLower(fi.Name()), strings.Trim(req.Mask, "*"))) {
			out = append(out, map[string]any{"path": p, "size": fi.Size(),
				"mtime": fi.ModTime().Unix()})
		}
		if len(out) >= 400 {
			return filepath.SkipAll
		}
		return nil
	})
	return out, nil
}

// psLines — резерв, если wmic нет: CIM через PowerShell.
func psLines(class, field string) []string {
	ps := fmt.Sprintf(`Get-CimInstance -ClassName %s | Select-Object -ExpandProperty %s`, class, field)
	cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
	cmd.SysProcAttr = hiddenAttr()
	var buf bytes.Buffer
	cmd.Stdout = &buf
	if err := cmd.Run(); err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(buf.String(), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, truncRunes(line, 120))
		}
	}
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}

// freeTempMB — свободно МиБ в %TEMP% (GetDiskFreeSpaceExW).
func freeTempMB() (uint64, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var free uint64
	r, _, _ := procGetDiskFreeSpaceEx.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&free)), 0, 0)
	if r == 0 {
		return 0, fmt.Errorf("нет данных о диске")
	}
	return free >> 20, nil
}

// cleanTemp — удалить свои артефакты в %TEMP% (nr-*.db, newrat-mod-*).
func cleanTemp() (string, error) {
	dir := os.TempDir()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	n := 0
	for _, e := range ents {
		nl := strings.ToLower(e.Name())
		if strings.HasPrefix(nl, "nr-") || strings.HasPrefix(nl, "newrat-mod-") || strings.HasPrefix(nl, "upd-seed") {
			if os.RemoveAll(filepath.Join(dir, e.Name())) == nil {
				n++
			}
		}
	}
	return fmt.Sprintf("удалено %d записей", n), nil
}
