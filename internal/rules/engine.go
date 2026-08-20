package rules

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/opslens/opslens/internal/model"
)

//go:embed builtin.yaml
var builtinFS embed.FS

type Condition struct {
	Field    string   `yaml:"field"`
	Equals   string   `yaml:"equals,omitempty"`
	Contains string   `yaml:"contains,omitempty"`
	Regex    string   `yaml:"regex,omitempty"`
	OneOf    []string `yaml:"one_of,omitempty"`
	compiled *regexp.Regexp
}

type Threshold struct {
	Count    int    `yaml:"count"`
	Within   string `yaml:"within"`
	GroupBy  string `yaml:"group_by"`
	duration time.Duration
}
type Rule struct {
	ID         string          `yaml:"id"`
	Title      string          `yaml:"title"`
	Kind       model.EventKind `yaml:"kind"`
	Severity   string          `yaml:"severity"`
	Confidence int             `yaml:"confidence"`
	MITRE      []string        `yaml:"mitre"`
	Conditions []Condition     `yaml:"conditions"`
	Threshold  *Threshold      `yaml:"threshold,omitempty"`
	Suppress   string          `yaml:"suppress,omitempty"`
	suppress   time.Duration
}
type document struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}
type occurrence struct{ at time.Time }
type Engine struct {
	rules      []Rule
	mu         sync.Mutex
	windows    map[string][]occurrence
	suppressed map[string]time.Time
}

func LoadBuiltin() (*Engine, error) {
	b, err := builtinFS.ReadFile("builtin.yaml")
	if err != nil {
		return nil, err
	}
	return Parse(b)
}
func Load(path string) (*Engine, error) {
	if path == "" {
		return LoadBuiltin()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}
func Parse(b []byte) (*Engine, error) {
	var d document
	if err := yaml.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	if d.Version != 1 {
		return nil, fmt.Errorf("unsupported rules version %d", d.Version)
	}
	ids := map[string]bool{}
	for i := range d.Rules {
		r := &d.Rules[i]
		if r.ID == "" || r.Title == "" || r.Kind == "" {
			return nil, fmt.Errorf("rule %d missing required fields", i)
		}
		if ids[r.ID] {
			return nil, fmt.Errorf("duplicate rule %s", r.ID)
		}
		ids[r.ID] = true
		if r.Suppress != "" {
			r.suppress, _ = time.ParseDuration(r.Suppress)
		}
		for j := range r.Conditions {
			if r.Conditions[j].Regex != "" {
				x, err := regexp.Compile(r.Conditions[j].Regex)
				if err != nil {
					return nil, fmt.Errorf("rule %s: %w", r.ID, err)
				}
				r.Conditions[j].compiled = x
			}
		}
		if r.Threshold != nil {
			r.Threshold.duration, _ = time.ParseDuration(r.Threshold.Within)
			if r.Threshold.Count < 2 || r.Threshold.duration <= 0 {
				return nil, fmt.Errorf("rule %s has invalid threshold", r.ID)
			}
		}
	}
	return &Engine{rules: d.Rules, windows: map[string][]occurrence{}, suppressed: map[string]time.Time{}}, nil
}

func (e *Engine) Evaluate(ev model.Event) []model.Detection {
	var payload map[string]any
	if json.Unmarshal(ev.Payload, &payload) != nil {
		return nil
	}
	now := ev.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []model.Detection
	for _, r := range e.rules {
		if r.Kind != ev.Kind || !matches(r.Conditions, payload) {
			continue
		}
		group := field(payload, "")
		if r.Threshold != nil {
			group = field(payload, r.Threshold.GroupBy)
			key := r.ID + "|" + ev.HostID + "|" + group
			cut := now.Add(-r.Threshold.duration)
			old := e.windows[key][:0]
			for _, x := range e.windows[key] {
				if !x.at.Before(cut) {
					old = append(old, x)
				}
			}
			old = append(old, occurrence{now})
			e.windows[key] = old
			if len(old) < r.Threshold.Count {
				continue
			}
		}
		key := r.ID + "|" + ev.HostID + "|" + group
		if until := e.suppressed[key]; until.After(now) {
			continue
		}
		if r.suppress > 0 {
			e.suppressed[key] = now.Add(r.suppress)
		}
		raw, _ := json.Marshal(map[string]any{"event": payload, "sequence": ev.Sequence, "observed_at": ev.ObservedAt})
		t := time.Now().UTC()
		out = append(out, model.Detection{ID: randomID(), RuleID: r.ID, HostID: ev.HostID, EventID: ev.ID, Title: r.Title, Severity: r.Severity, Confidence: r.Confidence, MITRE: r.MITRE, Evidence: raw, Status: "open", CreatedAt: t, UpdatedAt: t})
	}
	return out
}
func matches(cs []Condition, p map[string]any) bool {
	for _, c := range cs {
		v := strings.ToLower(field(p, c.Field))
		switch {
		case c.Equals != "" && v != strings.ToLower(c.Equals):
			return false
		case c.Contains != "" && !strings.Contains(v, strings.ToLower(c.Contains)):
			return false
		case c.compiled != nil && !c.compiled.MatchString(field(p, c.Field)):
			return false
		case len(c.OneOf) > 0:
			ok := false
			for _, x := range c.OneOf {
				if v == strings.ToLower(x) {
					ok = true
				}
			}
			if !ok {
				return false
			}
		}
	}
	return true
}
func field(p map[string]any, path string) string {
	if path == "" {
		return "all"
	}
	var cur any = p
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[part]
	}
	switch x := cur.(type) {
	case string:
		return x
	case float64:
		return fmt.Sprintf("%g", x)
	case bool:
		return fmt.Sprint(x)
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}
func randomID() string { b := make([]byte, 16); _, _ = rand.Read(b); return hex.EncodeToString(b) }
