//go:build linux

package collectors

import (
	"bufio"
	"context"
	"encoding/json"
	"github.com/opslens/opslens/internal/model"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type sshSource struct {
	log        *slog.Logger
	cursorPath string
}

func newSSHSource(log *slog.Logger, cursorPath string) Source {
	return &sshSource{log: log, cursorPath: cursorPath}
}
func (s *sshSource) Name() string { return "ssh-journal" }
func (s *sshSource) Run(ctx context.Context, out chan<- Observation) error {
	if _, err := exec.LookPath("journalctl"); err == nil {
		return s.journal(ctx, out)
	}
	return s.authLog(ctx, out)
}
func (s *sshSource) journal(ctx context.Context, out chan<- Observation) error {
	args := []string{"-u", "ssh.service", "-u", "sshd.service", "--output=json", "--follow", "--no-pager"}
	if cursor, err := os.ReadFile(s.cursorPath); err == nil && len(cursor) > 0 {
		args = append(args, "--after-cursor="+strings.TrimSpace(string(cursor)))
	} else {
		args = append(args, "--since=-30days")
	}
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	scan := bufio.NewScanner(pipe)
	scan.Buffer(make([]byte, 64*1024), 1024*1024)
	for scan.Scan() {
		var row struct {
			Message  string `json:"MESSAGE"`
			Realtime string `json:"__REALTIME_TIMESTAMP"`
			Cursor   string `json:"__CURSOR"`
		}
		if json.Unmarshal(scan.Bytes(), &row) != nil {
			continue
		}
		x, ok := ParseSSH(row.Message)
		if !ok {
			continue
		}
		at := time.Now()
		if micros, err := strconv.ParseInt(row.Realtime, 10, 64); err == nil {
			at = time.UnixMicro(micros)
		}
		if !emit(ctx, out, Observation{Kind: model.EventSSH, At: at, Payload: x, Priority: 3}) {
			break
		}
		if row.Cursor != "" {
			_ = os.WriteFile(s.cursorPath, []byte(row.Cursor+"\n"), 0600)
		}
	}
	_ = cmd.Wait()
	return scan.Err()
}
func (s *sshSource) authLog(ctx context.Context, out chan<- Observation) error {
	f, err := os.Open("/var/log/auth.log")
	if err != nil {
		return err
	}
	defer f.Close()
	_, _ = f.Seek(0, io.SeekStart)
	reader := bufio.NewReader(f)
	for {
		line, readErr := reader.ReadString('\n')
		if line != "" {
			if x, ok := ParseSSH(line); ok && !emit(ctx, out, Observation{Kind: model.EventSSH, At: time.Now(), Payload: x, Priority: 3}) {
				return ctx.Err()
			}
		}
		if readErr == io.EOF {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
				continue
			}
		}
		if readErr != nil {
			return readErr
		}
	}
}
