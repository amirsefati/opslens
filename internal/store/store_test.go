package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestEnrollmentTokenSingleUse(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	token, err := s.CreateEnrollmentToken(context.Background(), "test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.ConsumeEnrollmentToken(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if err = s.ConsumeEnrollmentToken(context.Background(), token); err == nil {
		t.Fatal("token reused")
	}
}
