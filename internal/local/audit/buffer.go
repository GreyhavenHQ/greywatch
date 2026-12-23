package audit

import (
	"encoding/json"
	"sync"
	"time"
)

// Buffer holds an extension's audit events until the host drains them. It is
// bounded: past Max events, new ones are counted, not kept, and the next
// Drain reports the loss as one AuditDropped event.
type Buffer struct {
	Max int // default 1000

	mu      sync.Mutex
	lines   [][]byte
	dropped int64
}

// Add buffers one event. Invalid reasons are ignored.
func (b *Buffer) Add(e Event) {
	if e.TS == 0 {
		e.TS = time.Now().UnixMilli()
	}
	if e.Normalize() != nil {
		return
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	limit := b.Max
	if limit <= 0 {
		limit = 1000
	}
	if len(b.lines) >= limit {
		b.dropped++
		return
	}
	b.lines = append(b.lines, line)
}

// Drain returns the buffered events as NDJSON and empties the buffer; nil
// when there is nothing.
func (b *Buffer) Drain() []byte {
	b.mu.Lock()
	lines, dropped := b.lines, b.dropped
	b.lines, b.dropped = nil, 0
	b.mu.Unlock()
	if dropped > 0 {
		e := Event{TS: time.Now().UnixMilli(), Reason: AuditDropped, Count: dropped}
		if line, err := json.Marshal(e); err == nil {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return nil
	}
	var out []byte
	for _, l := range lines {
		out = append(append(out, l...), '\n')
	}
	return out
}

// Counter turns a monotonic counter into audit events: each Delta call
// reports how much it grew since the previous call.
type Counter struct {
	mu   sync.Mutex
	last map[Reason]uint64
}

// Delta returns the growth of value for reason since the last call (0 the
// first time a counter is seen at 0). A value below the last one means the
// source restarted from 0: all of value is new.
func (c *Counter) Delta(reason Reason, value uint64) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == nil {
		c.last = map[Reason]uint64{}
	}
	prev := c.last[reason]
	c.last[reason] = value
	if value < prev {
		return int64(value)
	}
	return int64(value - prev)
}
