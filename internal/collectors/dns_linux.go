//go:build linux

package collectors

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/opslens/opslens/internal/model"
	"golang.org/x/sys/unix"
)

type dnsSource struct {
	log  *slog.Logger
	seen map[string]time.Time
}

func newDNSSource(log *slog.Logger) Source { return &dnsSource{log: log, seen: map[string]time.Time{}} }
func (d *dnsSource) Name() string          { return "dns-metadata" }
func (d *dnsSource) Run(ctx context.Context, out chan<- Observation) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	buf := make([]byte, 65536)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EAGAIN) {
			_, _ = unix.Poll(poll, 500)
			continue
		}
		if err != nil {
			return err
		}
		linkAddr, ok := from.(*unix.SockaddrLinklayer)
		if !ok || linkAddr.Pkttype != unix.PACKET_OUTGOING {
			continue
		}
		domain, destination, ok := parseDNSPacket(buf[:n])
		if !ok {
			continue
		}
		key := domain + "|" + destination
		now := time.Now()
		if last := d.seen[key]; now.Sub(last) < 5*time.Second {
			continue
		}
		d.seen[key] = now
		emit(ctx, out, Observation{Kind: model.EventNetwork, At: now, Payload: model.NetworkEvent{Action: "dns_query", Protocol: "udp", Destination: destination, Port: 53, Domain: domain}, Priority: 1})
	}
}
func parseDNSPacket(packet []byte) (string, string, bool) {
	if len(packet) < 14 {
		return "", "", false
	}
	offset := 14
	ether := binary.BigEndian.Uint16(packet[12:14])
	if ether == 0x8100 && len(packet) >= 18 {
		ether = binary.BigEndian.Uint16(packet[16:18])
		offset = 18
	}
	var dns []byte
	var destination string
	switch ether {
	case 0x0800:
		if len(packet) < offset+20 {
			return "", "", false
		}
		ihl := int(packet[offset]&0x0f) * 4
		if ihl < 20 || len(packet) < offset+ihl+8 || packet[offset+9] != 17 {
			return "", "", false
		}
		destination = net.IP(packet[offset+16 : offset+20]).String()
		udp := offset + ihl
		if binary.BigEndian.Uint16(packet[udp+2:udp+4]) != 53 {
			return "", "", false
		}
		dns = packet[udp+8:]
	case 0x86dd:
		if len(packet) < offset+48 || packet[offset+6] != 17 {
			return "", "", false
		}
		destination = net.IP(packet[offset+24 : offset+40]).String()
		udp := offset + 40
		if binary.BigEndian.Uint16(packet[udp+2:udp+4]) != 53 {
			return "", "", false
		}
		dns = packet[udp+8:]
	default:
		return "", "", false
	}
	name, ok := parseDNSQuestion(dns)
	return name, destination, ok
}
func parseDNSQuestion(message []byte) (string, bool) {
	if len(message) < 13 || message[2]&0x80 != 0 || binary.BigEndian.Uint16(message[4:6]) == 0 {
		return "", false
	}
	var labels []string
	for pos := 12; pos < len(message); {
		size := int(message[pos])
		pos++
		if size == 0 {
			break
		}
		if size > 63 || pos+size > len(message) {
			return "", false
		}
		label := string(message[pos : pos+size])
		for _, r := range label {
			if r < 33 || r > 126 {
				return "", false
			}
		}
		labels = append(labels, label)
		pos += size
		if len(labels) > 20 {
			return "", false
		}
	}
	name := strings.ToLower(strings.Join(labels, "."))
	return name, name != "" && len(name) <= 253
}
func htons(v uint16) uint16 { return v<<8 | v>>8 }
