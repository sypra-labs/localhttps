package main

import "testing"

func TestServeModeContract(t *testing.T) {
	valid := map[string]string{"": "personal", "cli": "cli", "ui": "ui", "personal": "personal", "system": "system"}
	for input, want := range valid {
		got, err := normalizeMode(input)
		if err != nil || got != want {
			t.Fatalf("normalizeMode(%q) = %q, %v; want %q, nil", input, got, err, want)
		}
	}
	if _, err := normalizeMode("invalid"); err == nil {
		t.Fatal("invalid mode must be rejected")
	}
}
