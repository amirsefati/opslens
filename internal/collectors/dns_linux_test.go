//go:build linux

package collectors

import "testing"

func TestParseDNSQuestion(t *testing.T) {
	message := make([]byte, 12)
	message[5] = 1
	message = append(message, 3, 'a', 'p', 'i', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	name, ok := parseDNSQuestion(message)
	if !ok || name != "api.example.com" {
		t.Fatalf("got %q %v", name, ok)
	}
}
