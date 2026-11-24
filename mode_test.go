package main

import "testing"

func TestServeModeContract(t *testing.T) {
	valid := map[string]string{"": "both", "cli": "cli", "ui": "ui"}
	for input, want := range valid {
		got, err := normalizeMode(input)
		if err != nil || got != want {
			t.Fatalf("normalizeMode(%q) = %q, %v; want %q, nil", input, got, err, want)
		}
	}
	if _, err := normalizeMode("both"); err == nil {
		t.Fatal("explicit both mode must be rejected")
	}
}
