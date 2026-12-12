package xdpdrop

// SetPort changes the blocked TCP port. It takes effect on the next packet,
// even while the program is attached.
func (o *DropObjects) SetPort(port uint16) error {
	return o.BlockedPort.Put(uint32(0), port)
}
