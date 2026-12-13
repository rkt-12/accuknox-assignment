package procfilter

import (
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// The kernel stores at most 15 characters of a process name.
const maxComm = 15

// CgroupRoot returns the cgroup v2 mount: /sys/fs/cgroup on unified hosts,
// /sys/fs/cgroup/unified on hybrid ones (such as WSL2).
func CgroupRoot() string {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		return "/sys/fs/cgroup"
	}
	return "/sys/fs/cgroup/unified"
}

// Configure sets which process is restricted and the one port it may use.
// Names longer than 15 characters are cut, as the kernel does.
func (o *FilterObjects) Configure(comm string, port uint16) error {
	var cfg FilterConfig
	for i := 0; i < len(comm) && i < maxComm; i++ {
		cfg.Comm[i] = int8(comm[i])
	}
	cfg.Port = port
	return o.ConfigMap.Put(uint32(0), cfg)
}

// Filter is the set of programs attached to a cgroup.
type Filter struct {
	FilterObjects
	links []link.Link
}

// Attach loads the programs, configures them and attaches them to the cgroup
// at path. Attached at the root, they cover every process on the host.
func Attach(path, comm string, port uint16) (*Filter, error) {
	f := &Filter{}
	if err := LoadFilterObjects(&f.FilterObjects, nil); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	if err := f.Configure(comm, port); err != nil {
		f.Close()
		return nil, fmt.Errorf("configure: %w", err)
	}
	hooks := []struct {
		prog   *ebpf.Program
		attach ebpf.AttachType
	}{
		{f.Connect4, ebpf.AttachCGroupInet4Connect},
		{f.Bind4, ebpf.AttachCGroupInet4Bind},
	}
	for _, h := range hooks {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: path, Attach: h.attach, Program: h.prog})
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("attach %v to %s: %w", h.attach, path, err)
		}
		f.links = append(f.links, l)
	}
	return f, nil
}

// Close detaches the programs and frees the maps.
func (f *Filter) Close() error {
	var errs []error
	for _, l := range f.links {
		errs = append(errs, l.Close())
	}
	return errors.Join(append(errs, f.FilterObjects.Close())...)
}
