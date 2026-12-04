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
	return classify(before(body, index))
}

func Contexts(body, marker string) []string {
	var out []string
	seen := map[string]bool{}
	offset := 0
	for {
		index := strings.Index(body[offset:], marker)
		if index < 0 {
			break
		}
		absolute := offset + index
		context := classify(before(body, absolute))
		if !seen[context] {
			seen[context] = true
			out = append(out, context)
		}
		offset = absolute + len(marker)
	}
	if len(out) == 0 {
		return []string{"unknown"}
	}
	return out
}

func before(body string, index int) string {
	start := index - 400
	if start < 0 {
		start = 0
	}
	return body[start:index]
}

func classify(before string) string {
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
		if containsUnescaped(middle, char) {
			survived.WriteString(char)
		}
	}
	return survived.String()
}

func RawReflected(body, payload string) bool {
	return strings.Contains(body, payload)
}

func RawReflectedUnescaped(body, payload string) bool {
	offset := 0
	for {
		index := strings.Index(body[offset:], payload)
		if index < 0 {
			return false
		}
		position := offset + index
		if position == 0 || body[position-1] != '\\' {
			return true
		}
		offset = position + 1
	}
}

func containsUnescaped(text, char string) bool {
	offset := 0
	for {
		index := strings.Index(text[offset:], char)
		if index < 0 {
			return false
		}
		position := offset + index
		if position == 0 || text[position-1] != '\\' {
			return true
		}
		offset = position + 1
	}
}

func Inert(body, payload string) bool {
	index := strings.Index(body, payload)
	if index < 0 {
		return false
	}
	preceding := strings.ToLower(before(body, index))
	for _, element := range []string{"textarea", "title", "noscript", "xmp"} {
		open := strings.LastIndex(preceding, "<"+element)
		if open >= 0 && !strings.Contains(preceding[open:], "</"+element) {
			if !strings.Contains(strings.ToLower(payload), "</"+element) {
				return true
			}
		}
	}
	return false
}
