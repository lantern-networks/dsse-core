package edgeplane

import (
	"io"
	"testing"
	"time"
)

func TestBytesPutBackAreReadFirstAndCounted(t *testing.T) {
	h := NewBufferedPipeHalf(muxVirtualConnCap)
	_, _ = h.Write([]byte("headbody"))
	looked := make([]byte, 4)
	if _, err := io.ReadFull(h, looked); err != nil {
		t.Fatal(err)
	}
	h.unread(looked)
	h.Close()
	if all, err := io.ReadAll(h); err != nil || string(all) != "headbody" {
		t.Fatalf("%q %v", all, err)
	}
	// Put back, they are part of what a held flow may keep.
	h = NewBufferedPipeHalf(muxVirtualConnCap)
	h.unread(make([]byte, 16*1024+1))
	if h.setAuthLimit(16*1024, true) {
		t.Fatal("bytes read ahead were not counted")
	}
	// Nothing returns to a flow that was ended.
	h = NewBufferedPipeHalf(muxVirtualConnCap)
	h.Discard()
	h.unread([]byte("late"))
	if n, err := h.Read(looked); n != 0 || err != io.EOF {
		t.Fatalf("read %d after the end: %v", n, err)
	}
}

func TestWaitReadable(t *testing.T) {
	h := NewBufferedPipeHalf(16)
	if h.waitReadable(20 * time.Millisecond) {
		t.Fatal("nothing was sent")
	}
	go func() { time.Sleep(20 * time.Millisecond); _, _ = h.Write([]byte("x")) }()
	if !h.waitReadable(5 * time.Second) {
		t.Fatal("what was sent was not noticed")
	}
}
