package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// gate is a read-write lock for many short writes among longer reads. With a
// plain one, all reads that have gathered go before each write, so that writes
// that came together wait for their reads one after the other. Here they go
// together, for as long as maxTurn.
type gate struct {
	lock    sync.RWMutex
	writing sync.Mutex // held by the one whose write it is
	writers atomic.Int64
	// turn is when the writers took lock, or zero. The holder of writing has it.
	turn time.Time
}

const maxTurn = 10 * time.Millisecond

func (g *gate) RLock()   { g.lock.RLock() }
func (g *gate) RUnlock() { g.lock.RUnlock() }

func (g *gate) Lock() {
	g.writers.Add(1)
	g.writing.Lock()
	if g.turn.IsZero() {
		g.lock.Lock()
		g.turn = time.Now()
	}
}

func (g *gate) Unlock() {
	// Whoever still counts as a writer is on the way to writing, and ends the turn.
	if g.writers.Add(-1) == 0 || time.Since(g.turn) > maxTurn {
		g.turn = time.Time{}
		g.lock.Unlock()
	}
	g.writing.Unlock()
}
