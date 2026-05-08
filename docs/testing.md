# Testing Notes

This project needs a Linux host or VM because the loader attaches real eBPF
programs to kernel hooks.

## Build Check

```sh
make build
```

This generates `bpf/vmlinux.h`, runs `bpf2go`, compiles the eBPF bytecode, and
builds the Go userspace binary.

## Tracepoint Check

Run the IDS on a safe interface such as loopback:

```sh
sudo ./bin/runtime-ids -iface lo
```

In another terminal, execute a command:

```sh
/bin/echo hello
```

The IDS should print an `execve` event containing the process name and filename.

## XDP Counter Check

The loader prints pass/drop counters every 10 seconds by default. Use a short
interval while testing:

```sh
sudo ./bin/runtime-ids -iface lo -stats-interval 2s
```

For driver/native XDP mode, use a physical NIC that supports native XDP:

```sh
sudo ./bin/runtime-ids -iface eth0 -xdp-mode driver
```
