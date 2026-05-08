//go:build linux

package main

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" ids ../../bpf/ids.bpf.c -- -I../../bpf

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	counterPass uint32 = 0
	counterDrop uint32 = 1
)

type ipv4LPMKey struct {
	PrefixLen uint32
	Addr      uint32
}

type execEvent struct {
	PID         uint32
	TID         uint32
	UID         uint32
	Reserved    uint32
	TimestampNS uint64
	Comm        [16]byte
	Filename    [256]byte
}

type printableExecEvent struct {
	TimestampNS uint64 `json:"timestamp_ns"`
	PID         uint32 `json:"pid"`
	TID         uint32 `json:"tid"`
	UID         uint32 `json:"uid"`
	Comm        string `json:"comm"`
	Filename    string `json:"filename"`
}

func main() {
	ifaceName := flag.String("iface", "", "network interface for the XDP program")
	blacklist := flag.String("blacklist-ip", "10.0.0.66", "comma-separated IPv4 addresses or CIDRs to drop at XDP")
	policyFile := flag.String("policy-file", "", "optional file containing one IPv4 address or CIDR per line")
	xdpMode := flag.String("xdp-mode", "generic", "XDP attach mode: generic, driver, or offload")
	jsonOutput := flag.Bool("json", false, "print execve events as JSON")
	statsInterval := flag.Duration("stats-interval", 10*time.Second, "packet counter print interval; use 0 to disable")
	flag.Parse()

	if *ifaceName == "" {
		log.Fatal("missing required -iface argument")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("remove memlock rlimit: %v", err)
	}

	var objs idsObjects
	if err := loadIdsObjects(&objs, nil); err != nil {
		log.Fatalf("load eBPF objects: %v", err)
	}
	defer objs.Close()

	policyEntries, err := loadPolicyEntries(*blacklist, *policyFile)
	if err != nil {
		log.Fatalf("load blacklist policy: %v", err)
	}
	loaded, err := addBlacklistPolicy(objs.IpBlacklist, objs.IpBlacklistCidrs, policyEntries)
	if err != nil {
		log.Fatalf("populate blacklist: %v", err)
	}
	log.Printf("loaded blacklist policy: %d exact IP(s), %d CIDR range(s)", loaded.ExactIPs, loaded.CIDRs)

	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("find interface %q: %v", *ifaceName, err)
	}

	xdpFlags, err := parseXDPMode(*xdpMode)
	if err != nil {
		log.Fatal(err)
	}

	xdpLink, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpBlacklist,
		Interface: iface.Index,
		Flags:     xdpFlags,
	})
	if err != nil {
		log.Fatalf("attach XDP to %s: %v", iface.Name, err)
	}
	defer xdpLink.Close()
	log.Printf("attached XDP program to %s in %s mode", iface.Name, *xdpMode)

	tpLink, err := link.Tracepoint("syscalls", "sys_enter_execve", objs.TraceExecve, nil)
	if err != nil {
		log.Fatalf("attach execve tracepoint: %v", err)
	}
	defer tpLink.Close()
	log.Print("attached tracepoint syscalls/sys_enter_execve")

	reader, err := ringbuf.NewReader(objs.ExecEvents)
	if err != nil {
		log.Fatalf("open ring buffer: %v", err)
	}
	defer reader.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		_ = reader.Close()
	}()

	if *statsInterval > 0 {
		go printPacketStats(objs.PacketCounters, *statsInterval)
	}

	log.Print("reading execve events; press Ctrl-C to stop")
	for {
		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("read ring buffer: %v", err)
			continue
		}

		var event execEvent
		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("decode event: %v", err)
			continue
		}

		printEvent(event, *jsonOutput)
	}
}

type loadedPolicy struct {
	ExactIPs int
	CIDRs    int
}

func loadPolicyEntries(cliEntries string, policyFile string) ([]string, error) {
	var entries []string
	for _, entry := range strings.Split(cliEntries, ",") {
		entry = strings.TrimSpace(entry)
		if entry != "" {
			entries = append(entries, entry)
		}
	}

	if policyFile != "" {
		file, err := os.Open(policyFile)
		if err != nil {
			return nil, err
		}
		defer file.Close()

		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if comment := strings.IndexByte(line, '#'); comment >= 0 {
				line = strings.TrimSpace(line[:comment])
			}
			if line != "" {
				entries = append(entries, line)
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	}

	if len(entries) == 0 {
		return nil, errors.New("blacklist policy is empty")
	}
	return entries, nil
}

func addBlacklistPolicy(exactMap *ebpf.Map, cidrMap *ebpf.Map, entries []string) (loadedPolicy, error) {
	var loaded loadedPolicy
	for _, entry := range entries {
		if strings.Contains(entry, "/") {
			if err := addCIDR(cidrMap, entry); err != nil {
				return loaded, err
			}
			loaded.CIDRs++
			continue
		}

		if err := addExactIP(exactMap, entry); err != nil {
			return loaded, err
		}
		loaded.ExactIPs++
	}

	return loaded, nil
}

func addExactIP(blacklist *ebpf.Map, ipText string) error {
	ip := net.ParseIP(ipText).To4()
	if ip == nil {
		return fmt.Errorf("%q is not a valid IPv4 address", ipText)
	}

	key := binary.LittleEndian.Uint32(ip)
	value := uint8(1)
	if err := blacklist.Put(key, value); err != nil {
		return fmt.Errorf("put exact IP %s in blacklist: %w", ipText, err)
	}
	return nil
}

func addCIDR(blacklist *ebpf.Map, cidrText string) error {
	ip, network, err := net.ParseCIDR(cidrText)
	if err != nil {
		return fmt.Errorf("%q is not a valid IPv4 CIDR: %w", cidrText, err)
	}
	ip = ip.To4()
	if ip == nil {
		return fmt.Errorf("%q is not an IPv4 CIDR", cidrText)
	}

	prefixLen, bits := network.Mask.Size()
	if bits != 32 {
		return fmt.Errorf("%q is not an IPv4 CIDR", cidrText)
	}
	networkIP := network.IP.To4()
	if networkIP == nil {
		return fmt.Errorf("%q is not an IPv4 CIDR", cidrText)
	}

	key := ipv4LPMKey{
		PrefixLen: uint32(prefixLen),
		Addr:      binary.LittleEndian.Uint32(networkIP),
	}
	value := uint8(1)
	if err := blacklist.Put(key, value); err != nil {
		return fmt.Errorf("put CIDR %s in blacklist: %w", cidrText, err)
	}
	return nil
}

func parseXDPMode(mode string) (link.XDPAttachFlags, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "generic", "skb":
		return link.XDPGenericMode, nil
	case "driver", "native", "drv":
		return link.XDPDriverMode, nil
	case "offload", "hw":
		return link.XDPOffloadMode, nil
	default:
		return 0, fmt.Errorf("unsupported -xdp-mode %q; use generic, driver, or offload", mode)
	}
}

func printEvent(event execEvent, asJSON bool) {
	normalized := printableExecEvent{
		TimestampNS: event.TimestampNS,
		PID:         event.PID,
		TID:         event.TID,
		UID:         event.UID,
		Comm:        cString(event.Comm[:]),
		Filename:    cString(event.Filename[:]),
	}

	if asJSON {
		encoded, err := json.Marshal(normalized)
		if err != nil {
			log.Printf("encode event: %v", err)
			return
		}
		fmt.Println(string(encoded))
		return
	}

	fmt.Printf("execve timestamp_ns=%d pid=%d tid=%d uid=%d comm=%q filename=%q\n",
		normalized.TimestampNS,
		normalized.PID,
		normalized.TID,
		normalized.UID,
		normalized.Comm,
		normalized.Filename,
	)
}

func printPacketStats(counters *ebpf.Map, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var lastPass uint64
	var lastDrop uint64
	for range ticker.C {
		pass, err := readPerCPUSum(counters, counterPass)
		if err != nil {
			log.Printf("read pass counter: %v", err)
			continue
		}
		drop, err := readPerCPUSum(counters, counterDrop)
		if err != nil {
			log.Printf("read drop counter: %v", err)
			continue
		}

		log.Printf("xdp stats pass=%d drop=%d pass_delta=%d drop_delta=%d",
			pass,
			drop,
			pass-lastPass,
			drop-lastDrop,
		)
		lastPass = pass
		lastDrop = drop
	}
}

func readPerCPUSum(counters *ebpf.Map, key uint32) (uint64, error) {
	values := make([]uint64, ebpf.MustPossibleCPU())
	if err := counters.Lookup(key, &values); err != nil {
		return 0, err
	}

	var sum uint64
	for _, value := range values {
		sum += value
	}
	return sum, nil
}

func cString(buf []byte) string {
	if idx := bytes.IndexByte(buf, 0); idx >= 0 {
		buf = buf[:idx]
	}
	return string(buf)
}
