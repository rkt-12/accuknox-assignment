package procfilter

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Not 4040: go test runs packages in parallel and xdpdrop's tests use it.
const allowed, other = 4050, 4051

func ownComm(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/self/comm")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func listen(t *testing.T, port int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
}

func dial(port int) error {
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err == nil {
		c.Close()
	}
	return err
}

// attach restricts this test binary itself, so the test can observe the hooks.
func attach(t *testing.T, comm string) *Filter {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("attaching cgroup programs needs root")
	}
	f, err := Attach(CgroupRoot(), comm, allowed)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestConnectOnlyToAllowedPort(t *testing.T) {
	listen(t, allowed)
	listen(t, other)
	f := attach(t, ownComm(t))

	if err := dial(allowed); err != nil {
		t.Errorf("connect to %d: %v, want success", allowed, err)
	}
	if err := dial(other); !errors.Is(err, syscall.EPERM) {
		t.Errorf("connect to %d: %v, want EPERM", other, err)
	}

	// Another process name is not restricted.
	if err := f.Configure("someoneelse", allowed); err != nil {
		t.Fatal(err)
	}
	if err := dial(other); err != nil {
		t.Errorf("unrestricted connect to %d: %v, want success", other, err)
	}
}

func bind(port int) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err == nil {
		ln.Close()
	}
	return err
}

func TestListenOnlyOnAllowedPort(t *testing.T) {
	f := attach(t, ownComm(t))

	if err := bind(allowed); err != nil {
		t.Errorf("listen on %d: %v, want success", allowed, err)
	}
	if err := bind(other); !errors.Is(err, syscall.EPERM) {
		t.Errorf("listen on %d: %v, want EPERM", other, err)
	}

	if err := f.Configure("someoneelse", allowed); err != nil {
		t.Fatal(err)
	}
	if err := bind(other); err != nil {
		t.Errorf("unrestricted listen on %d: %v, want success", other, err)
	}
}

func TestConfigureCutsLongNames(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF programs needs root")
	}
	var objs FilterObjects
	if err := LoadFilterObjects(&objs, nil); err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	if err := objs.Configure("a-very-long-process-name", 80); err != nil {
		t.Fatal(err)
	}
	var cfg FilterConfig
	if err := objs.ConfigMap.Lookup(uint32(0), &cfg); err != nil {
		t.Fatal(err)
	}
	var name []byte
	for _, c := range cfg.Comm {
		if c == 0 {
			break
		}
		name = append(name, byte(c))
	}
	if string(name) != "a-very-long-pro" || cfg.Port != 80 {
		t.Errorf("stored config %+v, want 15-char name and port 80", cfg)
	}
}
