package scan

import "testing"

func TestJSONLeaves(t *testing.T) {
	leaves := jsonLeaves(`{"a":"x","b":{"c":"y"},"n":1}`)
	seen := map[string]bool{}
	for _, leaf := range leaves {
		seen[leaf] = true
	}
	if !seen["/a"] || !seen["/b/c"] {
		t.Fatalf("missing leaves: %v", leaves)
	}
	if seen["/n"] {
		t.Fatal("numeric leaf should not be listed")
	}
}

func TestSetJSON(t *testing.T) {
	out, ok := setJSON(`{"a":"x","b":{"c":"y"}}`, "/b/c", "INJ")
	if !ok || out != `{"a":"x","b":{"c":"INJ"}}` {
		t.Fatalf("unexpected: %q ok=%v", out, ok)
	}
}

func TestPathSegmentsAndInject(t *testing.T) {
	segments := pathSegments("https://h/a/b/c")
	if len(segments) != 3 {
		t.Fatalf("want 3 segments, got %v", segments)
	}
	out, ok := injectPath("https://h/a/b/c", segments[1], "X Y")
	if !ok {
		t.Fatal("expected path injection")
	}
	if out != "https://h/a/X%20Y/c" {
		t.Fatalf("unexpected path injection: %s", out)
	}
}
