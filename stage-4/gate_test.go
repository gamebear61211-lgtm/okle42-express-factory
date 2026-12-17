package main

import (
	"sync"
	"testing"
	"time"
)

// Nobody sees a write half done, and everybody gets through.
func TestGate(t *testing.T) {
	var g gate
	var wg sync.WaitGroup
	a, b := 0, 0
	for range 20 {
		wg.Go(func() {
			for range 500 {
				g.Lock()
				a++
				b++
				g.Unlock()
			}
		})
		wg.Go(func() {
			for range 500 {
				g.RLock()
				if a != b {
					t.Errorf("%d and %d", a, b)
				}
				g.RUnlock()
			}
		})
	}
	wg.Wait()
	if a != 20*500 || !g.turn.IsZero() || !g.lock.TryLock() {
		t.Errorf("%d writes, the turn is from %v", a, g.turn)
	}
}

// Writes that wait together do not each wait for the reads, and reads do not wait
// for all writes.
func TestGateTurns(t *testing.T) {
	var g gate
	var wg sync.WaitGroup
	turns := map[time.Time]int{}
	g.RLock()
	for range 40 {
		wg.Go(func() {
			g.Lock()
			time.Sleep(time.Millisecond)
			turns[g.turn]++
			g.Unlock()
		})
	}
	for g.writers.Load() < 40 {
		time.Sleep(time.Millisecond)
	}
	g.RUnlock()
	wg.Wait()
	if len(turns) < 2 || len(turns) > 10 {
		t.Errorf("40 writes of a millisecond took %d turns", len(turns))
	}
}
