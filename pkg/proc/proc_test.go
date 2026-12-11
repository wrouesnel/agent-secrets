package proc

import "testing"

func TestTailBuffer(t *testing.T) {
	b := &TailBuffer{Limit: 4}
	_, _ = b.Write([]byte("ab"))
	if got, tr := b.Bytes(); string(got) != "ab" || tr {
		t.Fatal(string(got), tr)
	}
	_, _ = b.Write([]byte("cdef"))
	if got, tr := b.Bytes(); string(got) != "cdef" || !tr {
		t.Fatal(string(got), tr)
	}
}
