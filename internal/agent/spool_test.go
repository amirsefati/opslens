package agent

import (
	"context"
	"github.com/opslens/opslens/internal/model"
	"path/filepath"
	"testing"
	"time"
)

func TestSpoolOrderingAndAck(t *testing.T) {
	s, err := OpenSpool(filepath.Join(t.TempDir(), "spool.db"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for i := uint64(1); i <= 3; i++ {
		ok, err := s.Append(ctx, model.Event{Sequence: i, ID: string(rune('a' + i)), ObservedAt: time.Now()}, 2)
		if err != nil || !ok {
			t.Fatalf("append: %v %v", ok, err)
		}
	}
	batch, err := s.Batch(ctx, 2)
	if err != nil || len(batch) != 2 || batch[0].Sequence != 1 || batch[1].Sequence != 2 {
		t.Fatalf("bad batch: %#v %v", batch, err)
	}
	if err = s.Ack(ctx, 2); err != nil {
		t.Fatal(err)
	}
	batch, err = s.Batch(ctx, 10)
	if err != nil || len(batch) != 1 || batch[0].Sequence != 3 {
		t.Fatalf("bad ack: %#v %v", batch, err)
	}
}
