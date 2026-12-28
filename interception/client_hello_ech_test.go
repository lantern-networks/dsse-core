package interception

import "testing"

func TestWhetherAClientHelloOffersECH(t *testing.T) {
	hello := func(extensions ...byte) []byte {
		body := append(make([]byte, 34), 0, 0, 2, 0x13, 1, 1, 0, byte(len(extensions)>>8), byte(len(extensions)))
		body = append(body, extensions...)
		return append([]byte{0x16, 3, 1, 0, byte(len(body) + 4), 1, 0, 0, byte(len(body))}, body...)
	}
	for name, tc := range map[string]struct {
		record []byte
		want   bool
	}{
		"none":         {hello(), false},
		"others":       {hello(0, 0, 0, 1, 9, 0, 43, 0, 0), false},
		"last":         {hello(0, 0, 0, 1, 9, 0xfe, 0x0d, 0, 1, 7), true},
		"first":        {hello(0xfe, 0x0d, 0, 0, 0, 43, 0, 0), true},
		"cut short":    {hello(0, 0, 0, 9, 1), true},
		"not a record": {[]byte("GET / HTTP/1.1"), true},
	} {
		if got := ClientHelloOffersECH(tc.record); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
