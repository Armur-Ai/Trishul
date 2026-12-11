package agenthook

import (
	"encoding/json"
	"testing"
)

func TestDecodeEditInput(t *testing.T) {
	raw := json.RawMessage(`{
		"file_path": "/ws/a.go",
		"old_string": "foo",
		"new_string": "bar",
		"replace_all": true,
		"edits": [{"old_string":"x","new_string":"y"}]
	}`)
	ei := decodeEditInput(raw)
	if ei.FilePath != "/ws/a.go" || ei.OldString != "foo" || ei.NewString != "bar" || !ei.ReplaceAll {
		t.Errorf("unexpected decoded input: %+v", ei)
	}
	if len(ei.Edits) != 1 || ei.Edits[0].OldString != "x" {
		t.Errorf("multiedit edits not decoded: %+v", ei.Edits)
	}
}

func TestDecodeEditInput_MalformedIsTolerated(t *testing.T) {
	// Permissive decode: malformed JSON yields a zero-value struct, no panic.
	ei := decodeEditInput(json.RawMessage(`{not json`))
	if ei.FilePath != "" {
		t.Errorf("expected zero value on malformed input, got %+v", ei)
	}
}

func TestReconstructPre_WriteHasNoPre(t *testing.T) {
	// A whole-file Write cannot reconstruct prior content from the payload.
	if _, ok := reconstructPre("Write", editInput{Content: "whole file"}, []byte("whole file")); ok {
		t.Errorf("Write should report havePre=false")
	}
	// NotebookEdit likewise.
	if _, ok := reconstructPre("NotebookEdit", editInput{NewSource: "x"}, []byte("x")); ok {
		t.Errorf("NotebookEdit should report havePre=false")
	}
}

func TestReconstructPre_MultiEditReversesInOrder(t *testing.T) {
	ei := editInput{Edits: []struct {
		OldString  string `json:"old_string"`
		NewString  string `json:"new_string"`
		ReplaceAll bool   `json:"replace_all"`
	}{
		{OldString: "A", NewString: "B"},
		{OldString: "B", NewString: "C"},
	}}
	// Forward, each applied once: "A A" -> "B A" (A->B) -> "C A" (B->C).
	// Reversing newest-first on the post "C A" must recover "A A".
	pre, ok := reconstructPre("MultiEdit", ei, []byte("C A"))
	if !ok {
		t.Fatal("MultiEdit should report havePre=true")
	}
	if string(pre) != "A A" {
		t.Errorf("expected reversed pre 'A A', got %q", string(pre))
	}
}
