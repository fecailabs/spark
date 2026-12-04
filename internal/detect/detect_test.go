package detect

import "testing"

func TestContextHTML(t *testing.T) {
	body := "<div>spk0 here</div>"
	if got := Context(body, "spk0"); got != "html" {
		t.Fatalf("want html, got %s", got)
	}
}

func TestContextAttributeDouble(t *testing.T) {
	body := "<input value=\"spk0"
	if got := Context(body, "spk0"); got != "attr-double" {
		t.Fatalf("want attr-double, got %s", got)
	}
}

func TestContextScript(t *testing.T) {
	body := "<script>var x = spk0"
	if got := Context(body, "spk0"); got != "script" {
		t.Fatalf("want script, got %s", got)
	}
}

func TestContextURL(t *testing.T) {
	body := "<a href=spk0"
	if got := Context(body, "spk0"); got != "url" {
		t.Fatalf("want url, got %s", got)
	}
}

func TestSurvivors(t *testing.T) {
	body := "spk0<>'\"=`/spk0"
	got := Survivors(body, "spk0")
	for _, want := range []string{"<", ">", "'", "\"", "=", "/"} {
		if !contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestContextsMultiple(t *testing.T) {
	body := "<div>spk0</div><input value=\"spk0\"><script>var x=spk0</script>"
	got := Contexts(body, "spk0")
	want := map[string]bool{"html": true, "attr-double": true, "script": true}
	if len(got) != len(want) {
		t.Fatalf("want %d contexts, got %v", len(want), got)
	}
	for _, context := range got {
		if !want[context] {
			t.Fatalf("unexpected context %s in %v", context, got)
		}
	}
}

func TestInert(t *testing.T) {
	inert := "<textarea><svg onload=alert(1)>"
	if !Inert(inert, "<svg onload=alert(1)>") {
		t.Fatal("expected inert inside textarea")
	}
	live := "<div><svg onload=alert(1)>"
	if Inert(live, "<svg onload=alert(1)>") {
		t.Fatal("did not expect inert inside div")
	}
}

func TestReflected(t *testing.T) {
	if !Reflected("abcspk0def", "spk0") {
		t.Fatal("expected reflected")
	}
	if Reflected("abcdef", "spk0") {
		t.Fatal("unexpected reflection")
	}
}
