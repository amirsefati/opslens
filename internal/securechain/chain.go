package securechain

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/opslens/opslens/internal/model"
)

func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func Seal(e *model.Event, previous string, privateKey ed25519.PrivateKey) error {
	e.PreviousHash = previous
	e.Hash = ""
	e.Signature = ""
	b, err := canonical(*e)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	e.Hash = hex.EncodeToString(sum[:])
	e.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, sum[:]))
	return nil
}

func Verify(e model.Event, publicKey ed25519.PublicKey) error {
	wantHash := e.Hash
	sig, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	e.Hash, e.Signature = "", ""
	b, err := canonical(e)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != wantHash {
		return errors.New("event hash mismatch")
	}
	if !ed25519.Verify(publicKey, sum[:], sig) {
		return errors.New("event signature mismatch")
	}
	return nil
}

func canonical(e model.Event) ([]byte, error) { return json.Marshal(e) }
