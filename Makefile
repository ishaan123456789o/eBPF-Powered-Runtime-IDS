GO ?= go
IFACE ?= lo

.PHONY: vmlinux generate fmt build run clean

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

generate: vmlinux
	cd cmd/ids && $(GO) generate

fmt:
	$(GO) fmt ./...

build: generate
	$(GO) build -o bin/runtime-ids ./cmd/ids

run: build
	sudo ./bin/runtime-ids -iface "$(IFACE)"

clean:
	rm -rf bin cmd/ids/ids_bpf*.go cmd/ids/ids_bpf*.o
