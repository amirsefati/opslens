package securechain

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/opslens/opslens/internal/model"
)

func TestSealVerifyAndTamper(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e := model.Event{SchemaVersion: 1, ID: "e1", HostID: "h1", Sequence: 1, ObservedAt: time.Unix(1, 0).UTC(), Kind: model.EventSSH, Payload: json.RawMessage(`{"action":"accepted"}`)}
	if err := Seal(&e, "", priv); err != nil {
		t.Fatal(err)
	}
	if err := Verify(e, pub); err != nil {
		t.Fatal(err)
	}
	e.Payload = json.RawMessage(`{"action":"failed"}`)
	if err := Verify(e, pub); err == nil {
		t.Fatal("tampered event accepted")
	}
}
