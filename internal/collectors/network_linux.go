//go:build linux

package collectors

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"github.com/opslens/opslens/internal/model"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type networkSource struct {
	log  *slog.Logger
	seen map[string]time.Time
}

func newNetworkSource(log *slog.Logger) Source {
	return &networkSource{log: log, seen: map[string]time.Time{}}
}
func (n *networkSource) Name() string { return "proc-network-reconciliation" }
func (n *networkSource) Run(ctx context.Context, out chan<- Observation) error {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		n.scan(ctx, out)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
func (n *networkSource) scan(ctx context.Context, out chan<- Observation) {
	owners := socketOwners()
	now := time.Now()
	for _, spec := range []struct{ path, proto string }{{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"}, {"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp6"}} {
		f, err := os.Open(spec.path)
		if err != nil {
			continue
		}
		scan := bufio.NewScanner(f)
		if scan.Scan() {
		}
		for scan.Scan() {
			fields := strings.Fields(scan.Text())
			if len(fields) < 10 {
				continue
			}
			if strings.HasPrefix(spec.proto, "tcp") && fields[3] != "01" {
				continue
			}
			ip, port, ok := decodeProcAddr(fields[2])
			if !ok || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			inode := fields[9]
			pid := owners[inode]
			key := spec.proto + "|" + inode + "|" + fields[2]
			if _, ok = n.seen[key]; ok {
				continue
			}
			n.seen[key] = now
			exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			x := model.NetworkEvent{Action: "observed", Protocol: strings.TrimSuffix(spec.proto, "6"), Destination: ip.String(), Port: port, PID: pid, Executable: strings.TrimSuffix(exe, " (deleted)")}
			if !emit(ctx, out, Observation{Kind: model.EventNetwork, At: now, Payload: x, Priority: 1}) {
				f.Close()
				return
			}
		}
		f.Close()
	}
	for k, t := range n.seen {
		if now.Sub(t) > time.Hour {
			delete(n.seen, k)
		}
	}
}
func socketOwners() map[string]int {
	out := map[string]int{}
	dirs, _ := os.ReadDir("/proc")
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		fds, _ := os.ReadDir(filepath.Join("/proc", d.Name(), "fd"))
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join("/proc", d.Name(), "fd", fd.Name()))
			if err == nil && strings.HasPrefix(target, "socket:[") {
				out[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] = pid
			}
		}
	}
	return out
}
func decodeProcAddr(s string) (net.IP, int, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return nil, 0, false
	}
	port64, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return nil, 0, false
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return nil, 0, false
	}
	if len(raw) == 4 {
		raw[0], raw[3] = raw[3], raw[0]
		raw[1], raw[2] = raw[2], raw[1]
	} else if len(raw) == 16 {
		for i := 0; i < 16; i += 4 {
			raw[i], raw[i+3] = raw[i+3], raw[i]
			raw[i+1], raw[i+2] = raw[i+2], raw[i+1]
		}
	} else {
		return nil, 0, false
	}
	return net.IP(raw), int(port64), true
}
