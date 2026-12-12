package xdpdrop

import (
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

// listen opens a TCP listener on 127.0.0.1:port.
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

func TestAttachDropsOnLoopback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("attaching XDP needs root")
	}
	const blocked, open = 4040, 4041
	listen(t, blocked)
	listen(t, open)

	d, err := Attach("lo", blocked)
	if err != nil {
		t.Fatal(err)
	}
	if err := dial(blocked); err == nil {
		t.Errorf("connect to %d succeeded, want dropped", blocked)
	}
	if err := dial(open); err != nil {
		t.Errorf("connect to %d: %v, want success", open, err)
	}

	d.Close()
	if err := dial(blocked); err != nil {
		t.Errorf("connect to %d after detach: %v, want success", blocked, err)
	}
}
