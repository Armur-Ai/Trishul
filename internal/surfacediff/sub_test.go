package surfacediff

import (
	"reflect"
	"testing"
)

func TestSub_SetDifferenceDedupSorted(t *testing.T) {
	// a minus b, de-duplicated and sorted.
	got := sub([]string{"c", "a", "b", "a"}, []string{"b"})
	want := []string{"a", "c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sub = %v, want %v", got, want)
	}
}

func TestSub_EmptyWhenAllRemoved(t *testing.T) {
	if got := sub([]string{"x", "y"}, []string{"y", "x"}); len(got) != 0 {
		t.Errorf("expected empty, got %v", got)
	}
}

func TestSub_EmptyInputs(t *testing.T) {
	if got := sub(nil, nil); len(got) != 0 {
		t.Errorf("sub(nil,nil) should be empty, got %v", got)
	}
	if got := sub([]string{"only"}, nil); !reflect.DeepEqual(got, []string{"only"}) {
		t.Errorf("sub([only],nil) = %v, want [only]", got)
	}
}

func TestNewSurface_InitializesMap(t *testing.T) {
	s := newSurface()
	if s.MCPServers == nil {
		t.Errorf("newSurface must initialize MCPServers map")
	}
}
