// Package xdpdrop holds the XDP program that drops TCP packets to one port.
package xdpdrop

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.16.0 -cc clang -cflags "-O2 -g -Wall" -target bpfel Drop bpf/drop.c -- -I/usr/include/x86_64-linux-gnu
