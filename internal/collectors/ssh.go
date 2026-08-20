package collectors

import (
	"github.com/opslens/opslens/internal/model"
	"regexp"
	"strconv"
	"strings"
)

var sshAccepted = regexp.MustCompile(`Accepted (publickey|password|keyboard-interactive/pam) for ([^ ]+) from ([^ ]+) port ([0-9]+)(?: ssh2(?:: (.*))?)?`)
var sshFailed = regexp.MustCompile(`Failed (publickey|password|keyboard-interactive/pam) for (?:invalid user )?([^ ]+) from ([^ ]+) port ([0-9]+)`)
var sshSession = regexp.MustCompile(`pam_unix\(sshd:session\): session (opened|closed) for user ([^ (]+)`)

func ParseSSH(message string) (model.SSHEvent, bool) {
	if m := sshAccepted.FindStringSubmatch(message); m != nil {
		port, _ := strconv.Atoi(m[4])
		return model.SSHEvent{Action: "accepted", Method: m[1], Username: m[2], SourceIP: m[3], SourcePort: port, Fingerprint: strings.TrimSpace(m[5]), Message: message}, true
	}
	if m := sshFailed.FindStringSubmatch(message); m != nil {
		port, _ := strconv.Atoi(m[4])
		return model.SSHEvent{Action: "failed", Method: m[1], Username: m[2], SourceIP: m[3], SourcePort: port, Message: message}, true
	}
	if m := sshSession.FindStringSubmatch(message); m != nil {
		return model.SSHEvent{Action: "session_" + m[1], Username: m[2], Message: message}, true
	}
	return model.SSHEvent{}, false
}
