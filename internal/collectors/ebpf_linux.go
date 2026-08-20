//go:build linux

package collectors

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/opslens/opslens/internal/model"
)

type ebpfSource struct {
	log     *slog.Logger
	cache   sync.Map
	healthy atomic.Bool
}

func newEBPFSource(log *slog.Logger) Source { return &ebpfSource{log: log} }
func (e *ebpfSource) Name() string          { return "ebpf-process-network" }
func (e *ebpfSource) Healthy() bool         { return e.healthy.Load() }
func (e *ebpfSource) Run(ctx context.Context, out chan<- Observation) error {
	defer e.healthy.Store(false)
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("kernel BTF unavailable: %w", err)
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return fmt.Errorf("cgroup v2 unavailable: %w", err)
	}
	_ = rlimit.RemoveMemlock()
	events, err := ebpf.NewMap(&ebpf.MapSpec{Name: "opslens_events", Type: ebpf.RingBuf, MaxEntries: 1 << 24})
	if err != nil {
		return err
	}
	defer events.Close()
	var links []link.Link
	closeAll := func() {
		for _, l := range links {
			_ = l.Close()
		}
	}
	defer closeAll()
	for _, spec := range []struct {
		name string
		kind int32
	}{{"sched_process_exec", 1}, {"sched_process_exit", 2}} {
		prog, err := newProcessProgram(events, spec.kind)
		if err != nil {
			return err
		}
		defer prog.Close()
		lnk, err := link.Tracepoint("sched", spec.name, prog, nil)
		if err != nil {
			return err
		}
		links = append(links, lnk)
	}
	for _, spec := range []struct {
		attach ebpf.AttachType
		family int32
	}{{ebpf.AttachCGroupInet4Connect, 4}, {ebpf.AttachCGroupInet6Connect, 6}, {ebpf.AttachCGroupUDP4Sendmsg, 4}, {ebpf.AttachCGroupUDP6Sendmsg, 6}} {
		prog, err := newNetworkProgram(events, spec.attach, spec.family)
		if err != nil {
			e.log.Warn("eBPF network program unavailable", "attach", spec.attach, "error", err)
			continue
		}
		defer prog.Close()
		lnk, err := link.AttachCgroup(link.CgroupOptions{Path: "/sys/fs/cgroup", Attach: spec.attach, Program: prog})
		if err != nil {
			e.log.Warn("eBPF cgroup hook unavailable", "attach", spec.attach, "error", err)
			continue
		}
		links = append(links, lnk)
	}
	reader, err := ringbuf.NewReader(events)
	if err != nil {
		return err
	}
	defer reader.Close()
	e.healthy.Store(true)
	go func() { <-ctx.Done(); _ = reader.Close() }()
	for {
		record, err := reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		if len(record.RawSample) < 48 {
			continue
		}
		kind := binary.LittleEndian.Uint32(record.RawSample[8:12])
		pid := int(binary.LittleEndian.Uint32(record.RawSample[0:4]))
		uid := int(binary.LittleEndian.Uint32(record.RawSample[4:8]))
		switch kind {
		case 1:
			pe, _, err := readProcess(pid, &e.cache)
			if err == nil {
				emit(ctx, out, Observation{Kind: model.EventProcessExec, At: time.Now(), Payload: pe, Priority: 2})
			}
		case 2:
			emit(ctx, out, Observation{Kind: model.EventProcessExit, At: time.Now(), Payload: model.ProcessEvent{Action: "exit", PID: pid, UID: uid}, Priority: 2})
		case 4, 6:
			port := int(bitswap16(binary.LittleEndian.Uint16(record.RawSample[12:14])))
			protoNum := record.RawSample[14]
			proto := "tcp"
			if protoNum == 17 {
				proto = "udp"
			}
			var ip net.IP
			if kind == 4 {
				ip = net.IPv4(record.RawSample[16], record.RawSample[17], record.RawSample[18], record.RawSample[19])
			} else {
				ip = net.IP(append([]byte(nil), record.RawSample[16:32]...))
			}
			exe, _ := os.Readlink(filepath.Join("/proc", fmt.Sprint(pid), "exe"))
			emit(ctx, out, Observation{Kind: model.EventNetwork, At: time.Now(), Payload: model.NetworkEvent{Action: "connect", Protocol: proto, Destination: ip.String(), Port: port, PID: pid, UID: uid, Executable: strings.TrimSuffix(exe, " (deleted)")}, Priority: 1})
		}
	}
}

func newProcessProgram(events *ebpf.Map, kind int32) (*ebpf.Program, error) {
	ins := asm.Instructions{
		asm.StoreImm(asm.R10, -48, 0, asm.DWord), asm.StoreImm(asm.R10, -40, 0, asm.DWord), asm.StoreImm(asm.R10, -32, 0, asm.DWord), asm.StoreImm(asm.R10, -24, 0, asm.DWord), asm.StoreImm(asm.R10, -16, 0, asm.DWord), asm.StoreImm(asm.R10, -8, 0, asm.DWord),
		asm.FnGetCurrentPidTgid.Call(), asm.StoreMem(asm.R10, -48, asm.R0, asm.Word), asm.FnGetCurrentUidGid.Call(), asm.StoreMem(asm.R10, -44, asm.R0, asm.Word), asm.StoreImm(asm.R10, -40, int64(kind), asm.Word),
		asm.Mov.Reg(asm.R1, asm.R10), asm.Add.Imm(asm.R1, -36), asm.Mov.Imm(asm.R2, 16), asm.FnGetCurrentComm.Call(),
		asm.LoadMapPtr(asm.R1, events.FD()), asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, -48), asm.Mov.Imm(asm.R3, 48), asm.Mov.Imm(asm.R4, 0), asm.FnRingbufOutput.Call(), asm.Mov.Imm(asm.R0, 0), asm.Return()}
	return ebpf.NewProgram(&ebpf.ProgramSpec{Name: "opslens_process", Type: ebpf.TracePoint, License: "GPL", Instructions: ins})
}
func newNetworkProgram(events *ebpf.Map, attach ebpf.AttachType, family int32) (*ebpf.Program, error) {
	ins := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R1), asm.StoreImm(asm.R10, -48, 0, asm.DWord), asm.StoreImm(asm.R10, -40, 0, asm.DWord), asm.StoreImm(asm.R10, -32, 0, asm.DWord), asm.StoreImm(asm.R10, -24, 0, asm.DWord), asm.StoreImm(asm.R10, -16, 0, asm.DWord), asm.StoreImm(asm.R10, -8, 0, asm.DWord), asm.FnGetCurrentPidTgid.Call(), asm.StoreMem(asm.R10, -48, asm.R0, asm.Word), asm.FnGetCurrentUidGid.Call(), asm.StoreMem(asm.R10, -44, asm.R0, asm.Word), asm.StoreImm(asm.R10, -40, int64(family), asm.Word), asm.LoadMem(asm.R0, asm.R6, 24, asm.Word), asm.StoreMem(asm.R10, -36, asm.R0, asm.Half), asm.LoadMem(asm.R0, asm.R6, 36, asm.Word), asm.StoreMem(asm.R10, -34, asm.R0, asm.Byte)}
	if family == 4 {
		ins = append(ins, asm.LoadMem(asm.R0, asm.R6, 4, asm.Word), asm.StoreMem(asm.R10, -32, asm.R0, asm.Word))
	} else {
		for i := int16(0); i < 16; i += 4 {
			ins = append(ins, asm.LoadMem(asm.R0, asm.R6, 8+i, asm.Word), asm.StoreMem(asm.R10, -32+i, asm.R0, asm.Word))
		}
	}
	ins = append(ins, asm.LoadMapPtr(asm.R1, events.FD()), asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, -48), asm.Mov.Imm(asm.R3, 48), asm.Mov.Imm(asm.R4, 0), asm.FnRingbufOutput.Call(), asm.Mov.Imm(asm.R0, 1), asm.Return())
	return ebpf.NewProgram(&ebpf.ProgramSpec{Name: "opslens_connect", Type: ebpf.CGroupSockAddr, AttachType: attach, License: "GPL", Instructions: ins})
}
func bitswap16(v uint16) uint16 { return v>>8 | v<<8 }

var _ = bytes.Compare
