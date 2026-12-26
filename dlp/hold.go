package dlp

import "io"

// Hold charges the memory one upload occupies while it waits for a verdict to the same RetentionBudget the
// streaming guards use. A nil Hold charges nothing. It is for one goroutine; Release may come from another.
type Hold struct {
	budget *RetentionBudget
	held   int64
	closed bool
}

// Hold opens an empty reservation. A nil budget is the process default, as for a guard.
func (b *RetentionBudget) Hold() *Hold {
	if b == nil {
		b = processRetention
	}
	return &Hold{budget: b}
}

// Grow reserves n more bytes, before they are allocated. It returns ErrRetentionLimit when they do not fit.
func (h *Hold) Grow(n int) error {
	if h == nil {
		return nil
	}
	b := h.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if h.closed || n < 0 || int64(n) > b.perStream-h.held || int64(n) > b.process-b.used {
		return ErrRetentionLimit
	}
	h.held += int64(n)
	b.used += int64(n)
	return nil
}

// Size is how much is reserved now.
func (h *Hold) Size() int {
	if h == nil {
		return 0
	}
	h.budget.mu.Lock()
	defer h.budget.mu.Unlock()
	return int(h.held)
}

// Shrink gives n bytes back.
func (h *Hold) Shrink(n int) {
	if h == nil {
		return
	}
	h.budget.mu.Lock()
	defer h.budget.mu.Unlock()
	back := min(int64(n), h.held)
	h.held -= back
	h.budget.used -= back
}

// Release gives everything back. Nothing can be reserved afterwards.
func (h *Hold) Release() {
	if h == nil {
		return
	}
	h.budget.mu.Lock()
	defer h.budget.mu.Unlock()
	h.budget.used -= h.held
	h.held, h.closed = 0, true
}

// ReadHeld reads r to its end, or to limit bytes, reserving the buffer before each growth. What was read is
// returned with an error, ErrRetentionLimit included: nothing taken from r is lost.
func ReadHeld(r io.Reader, limit int, h *Hold) ([]byte, error) {
	var buf []byte
	for len(buf) < limit {
		if len(buf) == cap(buf) {
			size := max(4<<10, 2*cap(buf))
			if size > limit/2 {
				size = limit // one step to the end, not a last one for a few bytes
			}
			if err := h.Grow(size); err != nil {
				return buf, err
			}
			grown := make([]byte, len(buf), size)
			copy(grown, buf)
			h.Shrink(cap(buf))
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}
