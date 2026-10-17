// Package event implements a small pub/sub bus. Every interesting state
// change is published here and the HTTP layer forwards each event to
// connected browsers over Server-Sent Events.
package event

import (
	"sync"
	"time"
)

type Event struct {
	Type string    `json:"type"`
	Data any       `json:"data"`
	Time time.Time `json:"time"`
}

type Bus struct {
	mu   sync.Mutex
	subs map[int]chan Event
	next int
}

func NewBus() *Bus {
	return &Bus{subs: make(map[int]chan Event)}
}

// Subscribe returns a buffered channel and an unsubscribe func.
func (b *Bus) Subscribe(buf int) (<-chan Event, func()) {
	b.mu.Lock()
	ch := make(chan Event, buf)
	id := b.next
	b.next++
	b.subs[id] = ch
	b.mu.Unlock()

	return ch, func() {
		b.mu.Lock()
		if c, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(c)
		}
		b.mu.Unlock()
	}
}

// Publish sends to all subscribers; slow subscribers drop (never block).
func (b *Bus) Publish(typ string, data any) {
	ev := Event{Type: typ, Data: data, Time: time.Now()}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ch := range b.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}