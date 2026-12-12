// Package procfilter holds the cgroup eBPF programs that limit one process
// (by name) to a single TCP port.
package procfilter

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.16.0 -cc clang -cflags "-O2 -g -Wall" -target bpfel -type config Filter bpf/filter.c -- -I/usr/include/x86_64-linux-gnu
