package textdiff

import (
	"strings"
	"testing"
)

func same(s string) string { return s }

func TestFormat(t *testing.T) {
	saved := "! $$$ Md5 checksum: aaaa\nsystem\n    hostname A\n!\nip hotspot\n    host x permit\n!\n"
	running := "! $$$ Md5 checksum: bbbb\nsystem\n    hostname B\n!\nip hotspot\n    host x permit\n    host y deny\n!\n"
	got := Format(Lines(saved), Lines(running), same)
	want := "@@ system\n-     hostname A\n+     hostname B\n@@ ip hotspot\n+     host y deny\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestNoDifference(t *testing.T) {
	a := "! one comment\nsystem\n    hostname A\n"
	b := "! another comment\n\nsystem\n    hostname A\n"
	if got := Format(Lines(a), Lines(b), same); got != "" {
		t.Fatalf("comment and blank lines should not count: %q", got)
	}
}

func TestTopLevelChangeHasNoHeader(t *testing.T) {
	got := Format([]string{"ip nat Bridge0"}, nil, same)
	if got != "- ip nat Bridge0\n" {
		t.Fatalf("got %q", got)
	}
}

func TestCleanIsApplied(t *testing.T) {
	mask := func(s string) string { return strings.ReplaceAll(s, "SECRET", "[X]") }
	got := Format([]string{"user SECRET", "    password SECRET"}, []string{"user SECRET", "    password OTHER"}, mask)
	if strings.Contains(got, "SECRET") {
		t.Fatalf("clean was not applied to every line: %q", got)
	}
}

func TestLargeInputsUseTheCoarseDiff(t *testing.T) {
	var a, b []string
	for i := range 5000 {
		a = append(a, "    line "+strings.Repeat("x", i%7)+string(rune('a'+i%26)))
		b = append(b, "    line "+strings.Repeat("y", i%7)+string(rune('a'+i%26)))
	}
	if Format(a, b, same) == "" {
		t.Fatal("expected a difference")
	}
}
