package xdpdrop

import (
	"encoding/binary"
	"os"
	"testing"

	"github.com/cilium/ebpf"
)

const (
	xdpDrop = 1
	xdpPass = 2
)

// packet builds an Ethernet frame carrying an IPv4 or IPv6 header with the
// given protocol, followed by a 20-byte L4 header whose dest port is port.
func packet(ipv6 bool, proto byte, port uint16) []byte {
	var pkt []byte
	if ipv6 {
		pkt = append(make([]byte, 12), 0x86, 0xdd)
		ip := make([]byte, 40)
		ip[0] = 0x60
		ip[6] = proto
		pkt = append(pkt, ip...)
	} else {
		pkt = append(make([]byte, 12), 0x08, 0x00)
		ip := make([]byte, 20)
		ip[0] = 0x45
		ip[9] = proto
		pkt = append(pkt, ip...)
	}
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], 50000)
	binary.BigEndian.PutUint16(l4[2:], port)
	return append(pkt, l4...)
}

func load(t *testing.T) *DropObjects {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF programs needs root")
	}
	var objs DropObjects
	if err := LoadDropObjects(&objs, nil); err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(func() { objs.Close() })
	return &objs
}

func run(t *testing.T, prog *ebpf.Program, pkt []byte) uint32 {
	t.Helper()
	ret, err := prog.Run(&ebpf.RunOptions{Data: pkt})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return ret
}

func TestDropsTCPOnBlockedPort(t *testing.T) {
	objs := load(t)
	cases := []struct {
		name string
		pkt  []byte
		want uint32
	}{
		{"tcp4 to 4040", packet(false, 6, 4040), xdpDrop},
		{"tcp6 to 4040", packet(true, 6, 4040), xdpDrop},
		{"tcp4 to 80", packet(false, 6, 80), xdpPass},
		{"udp4 to 4040", packet(false, 17, 4040), xdpPass},
		{"truncated frame", packet(false, 6, 4040)[:30], xdpPass},
	}
	for _, c := range cases {
		if got := run(t, objs.XdpDropTcp, c.pkt); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestPortFromMap(t *testing.T) {
	objs := load(t)
	if err := objs.SetPort(8080); err != nil {
		t.Fatal(err)
	}
	if got := run(t, objs.XdpDropTcp, packet(false, 6, 8080)); got != xdpDrop {
		t.Errorf("8080 after SetPort(8080): got %d, want drop", got)
	}
	if got := run(t, objs.XdpDropTcp, packet(false, 6, 4040)); got != xdpPass {
		t.Errorf("4040 after SetPort(8080): got %d, want pass", got)
	}
}
