package memory_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/better-go-auth/goauth/src/app/repository/memory"
	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	"github.com/better-go-auth/goauth/src/app/repository/repotest"
	"github.com/better-go-auth/goauth/src/models"
)

func TestContract(t *testing.T) {
	repotest.Run(t, func(t *testing.T) repo_interfaces.IAuthRepos { return memory.New() })
}

// TestUpsertSession_HoldsTheLockAndReturnsACopy (Phase 6.5): concurrent upserts of different sessions with
// one token admit exactly one (the check and the write are one critical section), and the update path
// returns the stored row (a copy), not the caller's pointer.
func TestUpsertSession_HoldsTheLockAndReturnsACopy(t *testing.T) {
	ctx := context.Background()
	r := memory.New()

	// Step 1: the update path returns the stored row as a copy
	first := &models.Session{Base: models.Base{ID: "sid-copy"}, UserID: "u", Token: "tok-copy", ExpiresAt: time.Now().Add(time.Hour)}
	if _, err := r.UpsertSession(ctx, first); err != nil {
		t.Fatal(err)
	}
	update := &models.Session{Base: models.Base{ID: "sid-copy"}, UserID: "u", Token: "tok-copy-2", ExpiresAt: time.Now().Add(time.Hour)}
	got, err := r.UpsertSession(ctx, update)
	if err != nil {
		t.Fatal(err)
	}
	if got == update {
		t.Fatal("UpsertSession returned the caller's pointer")
	}
	if got.CreatedAt.IsZero() || got.Token != "tok-copy-2" {
		t.Fatalf("returned row is not the stored one: %+v", got.Base)
	}
	got.Token = "mutated-by-caller"
	if stored, _ := r.FindSessionByID(ctx, "sid-copy"); stored.Token != "tok-copy-2" {
		t.Fatalf("mutating the returned value changed the stored row: %q", stored.Token)
	}

	// Step 2: concurrent upserts racing for one token: exactly one wins
	const n = 16
	var wins atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			s := &models.Session{Base: models.Base{ID: fmt.Sprintf("sid-race-%d", i)}, UserID: "u", Token: "tok-race", ExpiresAt: time.Now().Add(time.Hour)}
			if _, err := r.UpsertSession(ctx, s); err == nil {
				wins.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d upserts with the same token succeeded, want exactly 1", wins.Load())
	}
}
