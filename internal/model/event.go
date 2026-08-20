package model

import (
	"encoding/json"
	"time"
)

const SchemaVersion = 1

type EventKind string

const (
	EventSSH         EventKind = "ssh"
	EventNetwork     EventKind = "network"
	EventProcessExec EventKind = "process.exec"
	EventProcessExit EventKind = "process.exit"
	EventHostHealth  EventKind = "host.health"
	EventDetection   EventKind = "detection"
)

type Event struct {
	SchemaVersion int             `json:"schema_version"`
	ID            string          `json:"event_id"`
	HostID        string          `json:"host_id"`
	Sequence      uint64          `json:"sequence"`
	ObservedAt    time.Time       `json:"observed_at"`
	ReceivedAt    time.Time       `json:"received_at,omitempty"`
	Kind          EventKind       `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
	PreviousHash  string          `json:"previous_hash"`
	Hash          string          `json:"hash"`
	Signature     string          `json:"signature"`
}

type Batch struct {
	Events []Event `json:"events"`
}

type SSHEvent struct {
	Action      string `json:"action"`
	Username    string `json:"username"`
	SourceIP    string `json:"source_ip"`
	SourcePort  int    `json:"source_port,omitempty"`
	Method      string `json:"method,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	Message     string `json:"message,omitempty"`
}

type NetworkEvent struct {
	Action      string `json:"action"`
	Protocol    string `json:"protocol"`
	Destination string `json:"destination"`
	Port        int    `json:"port"`
	Domain      string `json:"domain,omitempty"`
	PID         int    `json:"pid"`
	UID         int    `json:"uid"`
	Executable  string `json:"executable,omitempty"`
	BytesSent   uint64 `json:"bytes_sent,omitempty"`
	BytesRecv   uint64 `json:"bytes_received,omitempty"`
	DurationMS  int64  `json:"duration_ms,omitempty"`
}

type ProcessEvent struct {
	Action           string    `json:"action"`
	PID              int       `json:"pid"`
	PPID             int       `json:"ppid"`
	UID              int       `json:"uid"`
	EUID             int       `json:"euid"`
	Username         string    `json:"username,omitempty"`
	Executable       string    `json:"executable"`
	ParentExecutable string    `json:"parent_executable,omitempty"`
	Command          []string  `json:"command,omitempty"`
	SHA256           string    `json:"sha256,omitempty"`
	Package          string    `json:"package,omitempty"`
	Cgroup           string    `json:"cgroup,omitempty"`
	ContainerID      string    `json:"container_id,omitempty"`
	Deleted          bool      `json:"deleted,omitempty"`
	ExitCode         int       `json:"exit_code,omitempty"`
	StartedAt        time.Time `json:"started_at,omitempty"`
}

type HealthEvent struct {
	Status       string   `json:"status"`
	Kernel       string   `json:"kernel,omitempty"`
	EBPF         bool     `json:"ebpf"`
	CgroupV2     bool     `json:"cgroup_v2"`
	BTF          bool     `json:"btf"`
	SpoolBytes   int64    `json:"spool_bytes"`
	Dropped      uint64   `json:"dropped"`
	Capabilities []string `json:"capabilities,omitempty"`
	Message      string   `json:"message,omitempty"`
}

type Detection struct {
	ID         string          `json:"id"`
	RuleID     string          `json:"rule_id"`
	HostID     string          `json:"host_id"`
	EventID    string          `json:"event_id"`
	Title      string          `json:"title"`
	Severity   string          `json:"severity"`
	Confidence int             `json:"confidence"`
	MITRE      []string        `json:"mitre"`
	Evidence   json.RawMessage `json:"evidence"`
	Status     string          `json:"status"`
	Note       string          `json:"note,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

type Host struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Status        string    `json:"status"`
	LastSeen      time.Time `json:"last_seen"`
	LastSequence  uint64    `json:"last_sequence"`
	IntegrityOK   bool      `json:"integrity_ok"`
	IntegrityNote string    `json:"integrity_note,omitempty"`
}

type IPIdentity struct {
	IP          string    `json:"ip"`
	Alias       string    `json:"alias"`
	Owner       string    `json:"owner"`
	Description string    `json:"description"`
	Trusted     bool      `json:"trusted"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type Page[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}
