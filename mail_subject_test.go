package main

import (
	"strings"
	"testing"
	"time"
)

func TestMailSubjectOmitsCode(t *testing.T) {
	for _, lang := range []string{"en", "de"} {
		b, err := buildMessage("a@example.com", "b@corp.test", "48151623", time.Minute, lang, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		head, body, _ := strings.Cut(string(b), "\r\n\r\n")
		if strings.Contains(head, "48151623") || !strings.Contains(body, "48151623") {
			t.Errorf("%s: code must be in the body only:\n%s", lang, b)
		}
	}
}
