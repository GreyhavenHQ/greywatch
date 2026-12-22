package profile

import (
	"encoding/json"
	"fmt"
	"testing"
)

// bigLayer is a layer file with 9 Block cards (8 programs and all
// programs), 1024 rule paths each (MaxCardPaths): the largest file the
// checks see on every parse.
func bigLayer(tb testing.TB) []byte {
	tb.Helper()
	rules := func(card int) []map[string]any {
		var out []map[string]any
		for i := 0; i < 256; i++ {
			third := fmt.Sprintf("/**/k%d-%d.key", card, i)
			if card == 8 { // all programs: no split (every path has a prefix)
				third = fmt.Sprintf("~/keys%d/k%d.key", card, i)
			}
			out = append(out, map[string]any{"action": "deny", "ops": []string{"read", "write"}, "paths": []string{
				fmt.Sprintf("~/proj%d-%d/**/*.pem", card, i), fmt.Sprintf("~/data%d/s%d.txt", card, i),
				third, fmt.Sprintf("/opt/app%d/conf%d/**", card, i),
			}})
		}
		return out
	}
	var profiles []map[string]any
	for c := 0; c < 8; c++ {
		profiles = append(profiles, map[string]any{
			"id": fmt.Sprintf("p%d", c), "rules": []map[string]any{{"path": fmt.Sprintf("/opt/tool%d/bin/t", c)}},
			"fs_enforcement_mode": "enforce", "fs_rules": rules(c),
		})
	}
	all := map[string]any{"fs_enforcement_mode": "enforce", "fs_rules": rules(8)}
	b, err := json.Marshal(map[string]any{"version": 1, "profiles": profiles, "all_programs": all})
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// BenchmarkParseCompileBig is the extension's work for one push of the
// largest file: Parse, then Compile. Cold: a file not seen before (the
// check cache is emptied); warm: the same file again.
func BenchmarkParseCompileBig(b *testing.B) {
	b.Run("cold", func(b *testing.B) { benchParseCompile(b, true) })
	b.Run("warm", func(b *testing.B) { benchParseCompile(b, false) })
}

func benchParseCompile(b *testing.B, cold bool) {
	data := bigLayer(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if cold {
			resetCheckCache()
		}
		f, err := Parse(data)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := Compile(f, Options{Home: home}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkParseBig is Parse alone on the largest file.
func BenchmarkParseBig(b *testing.B) {
	data := bigLayer(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Parse(data); err != nil {
			b.Fatal(err)
		}
	}
}
