# AccuKnox eBPF assignment

Solutions to the three problem statements, in Go with
[cilium/ebpf](https://github.com/cilium/ebpf) loading the eBPF programs.

| Part | What | Code |
|------|------|------|
| 1 | Drop TCP packets to a port (default 4040), port set from userspace | `xdpdrop/`, `cmd/xdp-drop/` |
| 2 | Let one process (default `myprocess`) use only TCP port 4040 | `procfilter/`, `cmd/proc-filter/` |
| 3 | Explain the Go channel snippet | [`part3/README.md`](part3/README.md) |

## Requirements

- Linux 5.10+ with BPF and cgroup v2 (tested on Ubuntu 24.04 under WSL2,
  kernel 5.15)
- Go 1.22+
- root, to load and attach eBPF programs
- only to change the C code: `clang`, `llvm`, `libbpf-dev`, then `make generate`

The compiled eBPF objects and their Go bindings (`*_bpfel.o`, `*_bpfel.go`)
are committed, so building needs only Go.

```sh
make build   # bin/xdp-drop and bin/proc-filter
make test    # go vet + all tests (asks for sudo)
```

## Part 1: drop TCP packets on a port

`xdpdrop/bpf/drop.c` is an XDP program. For every packet arriving on the
interface it parses Ethernet → IPv4/IPv6 → TCP, with a bounds check before
each header, and returns `XDP_DROP` if the TCP destination port is the
blocked one, `XDP_PASS` otherwise.

The port lives in a one-slot `BPF_MAP_TYPE_ARRAY` (`blocked_port`) that
userspace writes, so it can be changed without reloading the program (0 means
the default, 4040).

```sh
sudo bin/xdp-drop -iface lo -port 4040
```

Check it, in a second terminal:

```sh
nc -lk 4040 &              # a server on the blocked port
nc -lk 8080 &              # and one on a free port
nc -zv -w2 127.0.0.1 4040  # times out: the SYN is dropped
nc -zv -w2 127.0.0.1 8080  # succeeds
```

Use `-iface eth0` to filter traffic coming from other machines.

**Tests** (`xdpdrop/`): hand-built IPv4/IPv6/UDP/truncated packets run through
the program with `BPF_PROG_TEST_RUN`; changing the port through the map; and
a real attach on `lo` showing connections to the blocked port fail while
others work, and work again after detaching.

## Part 2: allow only one port for a given process

`procfilter/bpf/filter.c` attaches two cgroup socket hooks to the root cgroup
v2, so they see every process on the host:

- `cgroup/connect4` runs on `connect()`: the restricted process may only open
  TCP connections to the allowed port.
- `cgroup/bind4` runs on `bind()`: the restricted process may only listen on
  the allowed TCP port, so it cannot receive connections on any other port.

Each hook reads the caller's name with `bpf_get_current_comm()` and compares
it with the name in the config map. Other processes return 1 (allowed)
straight away. For the restricted one, anything that is not TCP to the
allowed port returns 0 and the syscall fails with `EPERM`: the traffic never
leaves (or reaches) the process.

```sh
sudo bin/proc-filter -proc myprocess -port 4040
```

Check it end to end (a copy of `nc` named `myprocess` plays the process):

```sh
sudo scripts/test_proc_filter.sh
```

```
PASS  myprocess listens on 4040 -> ok
PASS  myprocess listens on 9090 -> blocked
PASS  nc listens on 9090 -> ok
PASS  myprocess connects to 4040 -> ok
PASS  myprocess connects to 9090 -> blocked
PASS  nc connects to 9090 -> ok
PASS  myprocess connects to 9090 after filter stops -> ok
0 failure(s)
```

**Tests** (`procfilter/`): the test binary restricts itself, then checks that
connecting/listening on the allowed port works, other ports get `EPERM`, and
another process name is not affected.

### Why cgroup hooks and not XDP/TC

XDP and TC see packets, not processes: by the time a packet is on the wire
there is no reliable way to know which program sent it or will receive it.
cgroup socket hooks run inside the `connect()`/`bind()` syscalls of the
process itself, where its name is available.

## Limitations

- Process matching is by name (`comm`, 15 characters max), as the task asks.
  Any binary renamed to `myprocess` is restricted; a restricted binary can
  escape by renaming itself. Matching by cgroup or PID would be stricter.
- Part 2 covers IPv4 (`connect4`, `bind4`). IPv6 needs the same logic on
  `connect6`/`bind6`; unconnected UDP (`sendmsg`) is not hooked.
- Part 1 does not walk IPv6 extension headers, and XDP only sees incoming
  packets.

## Part 3

See [`part3/README.md`](part3/README.md).
