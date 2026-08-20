package rules

import (
	"encoding/json"
	"github.com/opslens/opslens/internal/model"
	"testing"
	"time"
)

func TestBuiltinTempExecution(t *testing.T) {
	e, err := LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := json.Marshal(model.ProcessEvent{Action: "exec", Executable: "/tmp/dropper"})
	got := e.Evaluate(model.Event{ID: "x", HostID: "h", Kind: model.EventProcessExec, ObservedAt: time.Now(), Payload: p})
	if len(got) != 1 || got[0].RuleID != "exec-temporary-directory" {
		t.Fatalf("unexpected detections: %#v", got)
	}
}
func TestSSHThreshold(t *testing.T) {
	e, err := LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := json.Marshal(model.SSHEvent{Action: "failed", SourceIP: "203.0.113.4"})
	var got []model.Detection
	for i := 0; i < 6; i++ {
		got = e.Evaluate(model.Event{ID: string(rune('a' + i)), HostID: "h", Kind: model.EventSSH, ObservedAt: time.Now(), Payload: p})
	}
	if len(got) != 1 || got[0].RuleID != "ssh-brute-force" {
		t.Fatalf("unexpected detections: %#v", got)
	}
}
