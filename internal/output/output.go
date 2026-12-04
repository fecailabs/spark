package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fecailabs/spark/internal/scan"
)

type Writer struct {
	target io.Writer
	color  bool
	json   bool
}

func New(target io.Writer, color, asJSON bool) *Writer {
	return &Writer{target: target, color: color, json: asJSON}
}

func (w *Writer) Report(findings []scan.Finding) error {
	if w.json {
		encoder := json.NewEncoder(w.target)
		encoder.SetIndent("", "  ")
		return encoder.Encode(findings)
	}
	for _, finding := range findings {
		fmt.Fprintf(w.target, "%s %s\n", w.tag(finding.Confidence), finding.URL)
		fmt.Fprintf(w.target, "    param %s (%s) context %s\n", finding.Param, finding.Where, finding.Context)
		fmt.Fprintf(w.target, "    payload %s\n", finding.Payload)
		if finding.Survived != "" {
			fmt.Fprintf(w.target, "    unfiltered %s\n", finding.Survived)
		}
	}
	return nil
}

func (w *Writer) Summary(count, targets int) {
	fmt.Fprintf(w.target, "%d finding(s) across %d target(s)\n", count, targets)
}

func (w *Writer) tag(confidence string) string {
	label := strings.ToUpper(confidence)
	if !w.color {
		return "[" + label + "]"
	}
	code := "33"
	if confidence == "high" {
		code = "31"
	}
	return "\x1b[" + code + "m[" + label + "]\x1b[0m"
}
