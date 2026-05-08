# eBPF-Powered Runtime IDS

An eBPF-based runtime intrusion detection prototype that combines packet-level enforcement with host process telemetry. The project has two kernel programs and a Go control plane:

- An XDP program that parses Ethernet and IPv4 headers, checks exact-IP and CIDR blacklist maps, and drops matching packets before they enter the normal network stack.
- A tracepoint program on `sys_enter_execve` that records command execution events and streams them to userspace through a BPF ring buffer.
- A Go loader built with `github.com/cilium/ebpf` that compiles with `bpf2go`, loads the BPF objects, updates maps, attaches hooks, and prints events.

## Architecture

```text
             packets                         execve syscalls
                |                                  |
                v                                  v
        XDP program: xdp_blacklist        tracepoint: trace_execve
                |                                  |
                v                                  v
    BPF hash map: ip_blacklist            BPF ringbuf: exec_events
    BPF LPM trie: ip_blacklist_cidrs              |
    per-CPU array: packet_counters                |
                |                                 |
                +---------------+-----------------+
                                |
                                v
                  Go control plane: cmd/ids
```

The kernel code lives in [`bpf/ids.bpf.c`](bpf/ids.bpf.c). The userspace loader lives in [`cmd/ids/main.go`](cmd/ids/main.go).

Additional notes are in [`docs/architecture.md`](docs/architecture.md),
[`docs/policy-format.md`](docs/policy-format.md), and
[`docs/testing.md`](docs/testing.md).

## Features

- Verifier-safe Ethernet and IPv4 parsing with explicit packet bounds checks.
- XDP packet dropping through a `BPF_MAP_TYPE_HASH` exact IPv4 blacklist.
- CIDR-based network blocking through a `BPF_MAP_TYPE_LPM_TRIE`.
- Per-CPU packet counters for passed and dropped traffic.
- Runtime process telemetry from `sys_enter_execve`.
- Safe command extraction with `bpf_probe_read_user_str`.
- Low-overhead kernel-to-userspace delivery with `BPF_MAP_TYPE_RINGBUF`.
- Configurable XDP attach mode: generic, driver/native, or hardware offload.
- Multiple blacklist entries through a comma-separated CLI flag or policy file.
- Human-readable or JSON event output.

## Requirements

Build and run this on Linux with:

- Go 1.22 or newer
- `clang` and `llvm`
- `bpftool`
- A Linux kernel with BTF, eBPF, XDP, tracepoint, and ring buffer support
- Root privileges or equivalent capabilities for loading and attaching BPF programs

On Ubuntu/Debian, the core tools are typically available with:

```sh
sudo apt-get install -y clang llvm bpftool make golang
```

## Build

Generate `vmlinux.h`, compile the eBPF programs with `bpf2go`, and build the Go binary:

```sh
make build
```

The build creates:

```text
bin/runtime-ids
cmd/ids/ids_bpf*.go
cmd/ids/ids_bpf*.o
bpf/vmlinux.h
```

## Run

Run on an interface:

```sh
sudo ./bin/runtime-ids -iface eth0
```

Drop multiple exact source IPs:

```sh
sudo ./bin/runtime-ids -iface eth0 -blacklist-ip 10.0.0.66,192.168.1.50
```

Drop a CIDR range:

```sh
sudo ./bin/runtime-ids -iface eth0 -blacklist-ip 192.168.1.0/24
```

Load exact IPs and CIDRs from a policy file:

```sh
sudo ./bin/runtime-ids -iface eth0 -policy-file examples/blacklist.txt
```

Use native XDP driver mode when the NIC supports it:

```sh
sudo ./bin/runtime-ids -iface eth0 -xdp-mode driver
```

Print process events as JSON:

```sh
sudo ./bin/runtime-ids -iface eth0 -json
```

Example event:

```json
{"timestamp_ns":68129793350123,"pid":4242,"tid":4242,"uid":1000,"comm":"bash","filename":"/usr/bin/curl"}
```

The loader also prints XDP packet counters every 10 seconds:

```text
xdp stats pass=9821 drop=17 pass_delta=104 drop_delta=3
```

Disable periodic stats:

```sh
sudo ./bin/runtime-ids -iface eth0 -stats-interval 0
```

## Implementation Notes

The XDP program is intentionally strict about verifier safety. It validates the Ethernet header before reading `h_proto`, validates the minimum IPv4 header before reading IPv4 fields, checks `ihl`, and then verifies the full IPv4 header length before looking up the source address in `ip_blacklist` and `ip_blacklist_cidrs`.

Two blacklist data structures are used:

- `ip_blacklist`: `BPF_MAP_TYPE_HASH` for exact IPv4 source addresses.
- `ip_blacklist_cidrs`: `BPF_MAP_TYPE_LPM_TRIE` for longest-prefix CIDR matching.

Packet counters are stored in `packet_counters`, a `BPF_MAP_TYPE_PERCPU_ARRAY`. Per-CPU counters avoid contention in the XDP hot path, and the Go control plane periodically sums all CPU-local values for reporting.

The execve tracepoint reserves a fixed-size event in the ring buffer, clears it, records PID, TID, UID, monotonic kernel timestamp, process name, and the filename argument passed to `execve(2)`, then submits the event to userspace. The event struct uses an explicit reserved field so the Go decoder and C layout agree on alignment.

The Go control plane owns lifecycle and policy:

- Loads generated BPF objects.
- Loads policy from CLI flags and optional policy files.
- Populates `ip_blacklist` and `ip_blacklist_cidrs` before attachment.
- Attaches XDP to the selected interface.
- Attaches the syscall tracepoint.
- Handles shutdown on `SIGINT` and `SIGTERM`.
- Decodes ring buffer samples into typed Go structs.
- Reads and aggregates per-CPU packet counters.

## What I Learned

This project reinforced how eBPF security work is shaped by the verifier. Packet parsing has to be written so memory safety is obvious to the kernel, which means simple pointer arithmetic, clear bounds checks, and no unchecked header reads.

It also highlighted the difference between observability and enforcement. XDP is useful for fast network decisions, while tracepoints are better for host runtime visibility. Combining both gives a more complete view of system behavior.

Finally, it showed how important userspace control planes are for eBPF systems. The kernel programs stay small and focused, while Go handles configuration, attachment, policy loading, counter aggregation, event decoding, and integration points for future SIEM pipelines.

## Future Work

- Record namespace, cgroup, or container metadata for exec events.
- Add a small API for live policy updates without restarting the loader.
- Export JSON events to OpenTelemetry, Kafka, or a SIEM.
- Add tests around policy parsing and map key byte order.
