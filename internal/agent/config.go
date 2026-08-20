package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type Config struct {
	ServerURL       string        `json:"server_url"`
	EnrollmentToken string        `json:"enrollment_token,omitempty"`
	HostName        string        `json:"host_name,omitempty"`
	StateDir        string        `json:"state_dir"`
	CACert          string        `json:"ca_cert"`
	BatchSize       int           `json:"batch_size"`
	FlushInterval   time.Duration `json:"-"`
	SpoolMaxBytes   int64         `json:"spool_max_bytes"`
	RedactPatterns  []string      `json:"redact_patterns,omitempty"`
}

func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err = json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.ServerURL == "" || c.StateDir == "" || c.CACert == "" {
		return c, errors.New("server_url, state_dir, and ca_cert are required")
	}
	if c.BatchSize <= 0 || c.BatchSize > 1000 {
		c.BatchSize = 250
	}
	if c.SpoolMaxBytes <= 0 {
		c.SpoolMaxBytes = 1 << 30
	}
	c.FlushInterval = 2 * time.Second
	if c.HostName == "" {
		c.HostName, _ = os.Hostname()
	}
	return c, nil
}
func SaveConfig(path string, c Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}
