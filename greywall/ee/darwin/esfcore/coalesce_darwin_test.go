package main

import "testing"

func TestCoalesce(t *testing.T) {
	dedup = make(map[string]int64, 8) // isolate from any prior state

	if !coalesce(1, "open", "read", "/a", 1000) {
		t.Fatal("first occurrence should emit")
	}
	if coalesce(1, "open", "read", "/a", 1500) {
		t.Fatal("duplicate within the window should be dropped")
	}
	if !coalesce(1, "open", "read", "/a", 1000+coalesceWindowMs+1) {
		t.Fatal("a repeat past the window should emit again")
	}
	// Distinct key dimensions each emit.
	if !coalesce(1, "open", "read", "/b", 1500) {
		t.Error("different path should emit")
	}
	if !coalesce(2, "open", "read", "/a", 1500) {
		t.Error("different pid should emit")
	}
	if !coalesce(1, "write", "", "/a", 1500) {
		t.Error("different op should emit")
	}
	if !coalesce(1, "open", "write", "/a", 1500) {
		t.Error("different access (read vs write open) should emit")
	}
}
