package detect

import "strings"

func Reflected(body, marker string) bool {
	return strings.Contains(body, marker)
}

func Context(body, marker string) string {
	index := strings.Index(body, marker)
	if index < 0 {
		return "unknown"
	}
	start := index - 400
	if start < 0 {
		start = 0
	}
	before := body[start:index]
	lower := strings.ToLower(before)

	if openComment := strings.LastIndex(before, "<!--"); openComment >= 0 {
		if !strings.Contains(before[openComment:], "-->") {
			return "comment"
		}
	}
	if scriptOpen := strings.LastIndex(lower, "<script"); scriptOpen >= 0 {
		if !strings.Contains(lower[scriptOpen:], "</script") {
			return "script"
		}
	}
	if styleOpen := strings.LastIndex(lower, "<style"); styleOpen >= 0 {
		if !strings.Contains(lower[styleOpen:], "</style") {
			return "style"
		}
	}

	tagOpen := strings.LastIndex(before, "<")
	tagClose := strings.LastIndex(before, ">")
	if tagOpen > tagClose {
		attr := before[tagOpen:]
		if urlAttribute(attr) {
			return "url"
		}
		double := strings.Count(attr, "\"")
		single := strings.Count(attr, "'")
		if double%2 == 1 {
			return "attr-double"
		}
		if single%2 == 1 {
			return "attr-single"
		}
		return "attr-unquoted"
	}
	return "html"
}

func urlAttribute(attr string) bool {
	lower := strings.ToLower(attr)
	equals := strings.LastIndex(lower, "=")
	if equals < 0 {
		return false
	}
	name := strings.TrimRight(lower[:equals], " \t\r\n")
	for _, candidate := range []string{"href", "src", "action", "formaction", "data"} {
		if strings.HasSuffix(name, candidate) {
			return true
		}
	}
	return false
}

func Survivors(body, marker string) string {
	first := strings.Index(body, marker)
	if first < 0 {
		return ""
	}
	rest := body[first+len(marker):]
	second := strings.Index(rest, marker)
	if second < 0 {
		return ""
	}
	middle := rest[:second]
	var survived strings.Builder
	for _, char := range []string{"<", ">", "'", "\"", "=", "`", "/"} {
		if strings.Contains(middle, char) {
			survived.WriteString(char)
		}
	}
	return survived.String()
}

func RawReflected(body, payload string) bool {
	return strings.Contains(body, payload)
}
