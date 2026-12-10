package logsafe

import "testing"

func TestString(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"example.com", 0, "example.com"},
		{"evil\nlevel=ERROR msg=forged", 0, "evil?level=ERROR msg=forged"},
		{"\x1b[31mred", 0, "?[31mred"},
		{"café", 0, "caf??"},
		{"abcdef", 3, "abc..."},
		{"", 5, ""},
	}
	for _, c := range cases {
		if got := String(c.in, c.max); got != c.want {
			t.Errorf("String(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}
