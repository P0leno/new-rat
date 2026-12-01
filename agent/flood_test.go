//go:build windows

package agent

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestCsum(t *testing.T) {
	// заголовок 0x45 0x00 ... — сумма с обратным кодом для нулей = 0xFFFF
	if got := csum([]byte{0x45, 0, 0, 20, 0, 1, 0x40, 0, 64, 17, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}); got == 0 {
		t.Error("пустая сумма")
	}
}

func TestBuildUDP(t *testing.T) {
	pkt := make([]byte, 200)
	src := net.IP{8, 8, 8, 8}
	dst := net.IP{1, 1, 1, 1}
	if err := buildUDP(pkt, src, dst, 53, 1); err != nil {
		t.Fatal(err)
	}
	if pkt[0] != 0x45 || pkt[9] != 17 {
		t.Errorf("заголовок: ver/ihl=%x proto=%d", pkt[0], pkt[9])
	}
	if binary.BigEndian.Uint16(pkt[2:]) != 200 {
		t.Error("длина не совпадает")
	}
	if string(pkt[12:16]) != string(src.To4()) || string(pkt[16:20]) != string(dst.To4()) {
		t.Error("адреса неверны")
	}
	if binary.BigEndian.Uint16(pkt[20+2:]) != 53 {
		t.Error("порт назначения")
	}
}

func TestParseFlood(t *testing.T) {
	c, err := parseFlood("example.com 443 udp 60 spoof 8")
	if err != nil || c.Port != 443 || c.Mode != "udp" || !c.Spoof || c.Threads != 8 || c.Duration.Seconds() != 60 {
		t.Fatalf("%+v %v", c, err)
	}
	if c, _ := parseFlood("1.1.1.1"); c.Port != 80 || c.Mode != "udp" || c.Duration.Seconds() != 300 {
		t.Errorf("дефолты: %+v", c)
	}
	if _, err := parseFlood("1.1.1.1 70000"); err == nil {
		t.Error("порт 70000 должен не пройти")
	}
}
