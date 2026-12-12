package xdpdrop

import (
	"fmt"
	"net"

	"github.com/cilium/ebpf/link"
)

// SetPort changes the blocked TCP port. It takes effect on the next packet,
// even while the program is attached.
func (o *DropObjects) SetPort(port uint16) error {
	return o.BlockedPort.Put(uint32(0), port)
}

// Dropper is the XDP program attached to one interface.
type Dropper struct {
	DropObjects
	link link.Link
}

// Attach loads the program, sets the port and attaches it to iface.
// The kernel picks native XDP when the driver supports it, else generic.
func Attach(iface string, port uint16) (*Dropper, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	d := &Dropper{}
	if err := LoadDropObjects(&d.DropObjects, nil); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	if err := d.SetPort(port); err != nil {
		d.DropObjects.Close()
		return nil, fmt.Errorf("set port: %w", err)
	}
	d.link, err = link.AttachXDP(link.XDPOptions{Program: d.XdpDropTcp, Interface: ifc.Index})
	if err != nil {
		d.DropObjects.Close()
		return nil, fmt.Errorf("attach to %s: %w", iface, err)
	}
	return d, nil
}

// Close detaches the program and frees its maps.
func (d *Dropper) Close() error {
	d.link.Close()
	return d.DropObjects.Close()
}
