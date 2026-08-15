package filepair

import "testing"

func TestMatchesAny(t *testing.T) {
	tests := []struct {
		name     string
		patterns []string
		want     bool
	}{
		{"app.example.com", []string{"*.example.com"}, true},
		{"APP.EXAMPLE.COM.", []string{"*.example.com"}, true},
		{"example.com", []string{"*.example.com"}, false},
		{"deep.app.example.com", []string{"*.example.com"}, false},
		{"example.com", []string{"example.com"}, true},
		{"other.example.com", []string{"example.com"}, false},
	}
	for _, tt := range tests {
		if got := matchesAny(tt.name, tt.patterns); got != tt.want {
			t.Errorf("matchesAny(%q, %q) = %v; want %v", tt.name, tt.patterns, got, tt.want)
		}
	}
}
