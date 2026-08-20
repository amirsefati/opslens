package collectors

import "testing"

func TestParseSSH(t *testing.T) {
	x, ok := ParseSSH("Accepted publickey for amir from 203.0.113.9 port 42212 ssh2: ED25519 SHA256:abc")
	if !ok || x.Action != "accepted" || x.Username != "amir" || x.SourceIP != "203.0.113.9" || x.SourcePort != 42212 {
		t.Fatalf("bad parse: %#v", x)
	}
	x, ok = ParseSSH("Failed password for invalid user admin from 198.51.100.2 port 22 ssh2")
	if !ok || x.Username != "admin" {
		t.Fatalf("bad failure: %#v", x)
	}
}
