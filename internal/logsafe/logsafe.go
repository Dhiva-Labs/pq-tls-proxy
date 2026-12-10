// Package logsafe sanitizes client-controlled values before they are logged.
//
// slog's handlers already quote or escape values, but client-supplied strings
// (SNI, request paths, certificate subjects) are additionally bounded in length
// and stripped of control and non-ASCII characters so they cannot forge log
// lines, inflate log volume or carry terminal escape sequences.
package logsafe

import "strings"

// DefaultMax is the default maximum length of a sanitized value.
const DefaultMax = 256

// String returns s truncated to max bytes with every byte outside printable
// ASCII replaced by '?'. A trailing "..." marks truncation.
func String(s string, max int) string {
	if max <= 0 {
		max = DefaultMax
	}
	truncated := false
	if len(s) > max {
		s = s[:max]
		truncated = true
	}
	clean := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e {
			clean = false
			break
		}
	}
	if clean && !truncated {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			b.WriteByte('?')
			continue
		}
		b.WriteByte(c)
	}
	if truncated {
		b.WriteString("...")
	}
	return b.String()
}
