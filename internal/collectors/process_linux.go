//go:build linux

package collectors

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/opslens/opslens/internal/model"
)

type processSource struct {
	log   *slog.Logger
	seen  map[string]struct{}
	cache sync.Map
}

func newProcessSource(log *slog.Logger) Source {
	return &processSource{log: log, seen: map[string]struct{}{}}
}
func (p *processSource) Name() string { return "proc-reconciliation" }
func (p *processSource) Run(ctx context.Context, out chan<- Observation) error {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		if err := p.scan(ctx, out); err != nil {
			p.log.Warn("process reconciliation failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
func (p *processSource) scan(ctx context.Context, out chan<- Observation) error {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return err
	}
	current := map[string]struct{}{}
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || !d.IsDir() {
			continue
		}
		pe, key, err := readProcess(pid, &p.cache)
		if err != nil {
			continue
		}
		current[key] = struct{}{}
		if _, ok := p.seen[key]; !ok {
			pe.Action = "snapshot"
			if !emit(ctx, out, Observation{Kind: model.EventProcessExec, At: time.Now(), Payload: pe, Priority: 2}) {
				return ctx.Err()
			}
		}
	}
	p.seen = current
	return nil
}
func readProcess(pid int, cache *sync.Map) (model.ProcessEvent, string, error) {
	base := fmt.Sprintf("/proc/%d", pid)
	stat, err := os.ReadFile(filepath.Join(base, "stat"))
	if err != nil {
		return model.ProcessEvent{}, "", err
	}
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return model.ProcessEvent{}, "", errors.New("invalid proc stat")
	}
	parts := strings.Fields(string(stat)[end+1:])
	if len(parts) < 20 {
		return model.ProcessEvent{}, "", errors.New("short proc stat")
	}
	ppid, _ := strconv.Atoi(parts[1])
	start := parts[19]
	exe, err := os.Readlink(filepath.Join(base, "exe"))
	if err != nil {
		return model.ProcessEvent{}, "", err
	}
	deleted := strings.HasSuffix(exe, " (deleted)")
	cleanExe := strings.TrimSuffix(exe, " (deleted)")
	cmdRaw, _ := os.ReadFile(filepath.Join(base, "cmdline"))
	var cmd []string
	for _, x := range strings.Split(string(cmdRaw), "\x00") {
		if x != "" {
			cmd = append(cmd, x)
		}
	}
	uid, euid := readUID(filepath.Join(base, "status"))
	username := ""
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		username = u.Username
	}
	cgroupRaw, _ := os.ReadFile(filepath.Join(base, "cgroup"))
	cg := strings.TrimSpace(string(cgroupRaw))
	container := containerID(cg)
	sum := hashCached(cleanExe, cache)
	pkg := packageCached(cleanExe, cache)
	parentExe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", ppid))
	return model.ProcessEvent{Action: "exec", PID: pid, PPID: ppid, UID: uid, EUID: euid, Username: username, Executable: cleanExe, ParentExecutable: strings.TrimSuffix(parentExe, " (deleted)"), Command: cmd, SHA256: sum, Package: pkg, Cgroup: cg, ContainerID: container, Deleted: deleted}, fmt.Sprintf("%d:%s", pid, start), nil
}
func readUID(path string) (int, int) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if strings.HasPrefix(s.Text(), "Uid:") {
			x := strings.Fields(s.Text())
			if len(x) > 1 {
				ruid, _ := strconv.Atoi(x[1])
				euid := ruid
				if len(x) > 2 {
					euid, _ = strconv.Atoi(x[2])
				}
				return ruid, euid
			}
		}
	}
	return 0, 0
}
func hashCached(path string, cache *sync.Map) string {
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	key := fmt.Sprintf("hash:%s:%d:%d", path, st.Size(), st.ModTime().UnixNano())
	if v, ok := cache.Load(key); ok {
		return v.(string)
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 128*1024)
	for {
		n, e := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if e != nil {
			break
		}
	}
	v := hex.EncodeToString(h.Sum(nil))
	cache.Store(key, v)
	return v
}
func packageCached(path string, cache *sync.Map) string {
	key := "pkg:" + path
	if v, ok := cache.Load(key); ok {
		return v.(string)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "dpkg-query", "-S", path).Output()
	v := ""
	if err == nil {
		v = strings.SplitN(string(b), ":", 2)[0]
	}
	cache.Store(key, v)
	return v
}
func containerID(cgroup string) string {
	for _, part := range strings.FieldsFunc(cgroup, func(r rune) bool { return r == '/' || r == ':' || r == '\n' }) {
		part = strings.TrimSuffix(strings.TrimPrefix(part, "docker-"), ".scope")
		if len(part) >= 12 && isHex(part) {
			return part
		}
	}
	return ""
}
func isHex(s string) bool { _, err := hex.DecodeString(s[:len(s)/2*2]); return err == nil }

var _ = syscall.Getpid
