package runner

import (
	"strings"
	"testing"
	"time"
)

func literalTexts(src string) []string {
	var out []string
	scanStringLiterals(src, func(l strLit) { out = append(out, l.Text) })
	return out
}

const bs = "\\" // a backslash, kept apart from what follows it

func TestLexerStringLiterals(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []string // must all be found
		not  []string // must not be found
	}{
		{
			name: "escapes",
			src: `var a = "x\/y", b = 'it\'s', c = "\x2Fapi\x2Fv1", d = "` + bs + `u002Fesc", e = "` + bs + `u{2F}brace", f = "tab\there";` +
				"var g = 'line " + bs + "\ncontinued';",
			want: []string{"x/y", "it's", "/api/v1", "/esc", "/brace", "tab\there", "line continued"},
		},
		{
			name: "comments are not strings",
			src:  "// \"not1\" 'not2'\n/* \"not3\" \n `not4` */ var z = \"yes\"; // 'not5'",
			want: []string{"yes"},
			not:  []string{"not1", "not2", "not3", "not4", "not5"},
		},
		{
			name: "regex literals are not strings",
			src:  `var r = /"['` + "`" + `]/g, s = "after1"; if (/'[/]"/.test(x)) { y = 'after2'; } var q = a / b / "after3";`,
			want: []string{"after1", "after2", "after3"},
			not:  []string{"]/g, s = ", "['"},
		},
		{
			name: "template literals",
			src:  "var u = `/api/${id}/x/${f(`inner/${y}`)}`; var o = `a${ {k: \"v}\"}.k }b`; var p = `plain`;",
			want: []string{"/api/{var}/x/{var}", "inner/{var}", "a{var}b", "v}", "plain"},
		},
		{
			name: "an unterminated string does not swallow the rest",
			src:  "var a = \"abc\nvar b = \"ok\";",
			want: []string{"ok"},
		},
		{
			name: "literals inside literals",
			src:  `var cfg = JSON.parse('{"url":"/nested/path","n":1}'); var h = "<a href='/from/html'>x</a>";`,
			want: []string{`{"url":"/nested/path","n":1}`, "/nested/path", "/from/html"},
		},
	}
	for _, c := range cases {
		got := literalTexts(c.src)
		for _, w := range c.want {
			if !contains(got, w) {
				t.Errorf("%s: literal %q not found in %q", c.name, w, got)
			}
		}
		for _, n := range c.not {
			if contains(got, n) {
				t.Errorf("%s: %q was read as a string literal (%q)", c.name, n, got)
			}
		}
	}
}

// Text that is not JavaScript (stray backticks, unbalanced everything)
// neither hangs nor panics.
func TestLexerSurvivesGarbage(t *testing.T) {
	inputs := []string{
		strings.Repeat("some `markdown text\n", 5000),
		strings.Repeat("`${", 5000),
		strings.Repeat("{[(", 5000) + strings.Repeat("/", 5000),
		strings.Repeat(`"\`, 5000),
		strings.Repeat("`${`", 3000),
		"`" + strings.Repeat("a", 600<<10),
		strings.Repeat(`'<a href="x">`+"`"+`</a>' + `, 3000),
		"", "`", "\"", "'", "/", "${", bs,
	}
	for i, in := range inputs {
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = literalTexts(in)
			_ = ExtractEndpoints(in)
			_ = ExtractParameters(in)
			if len(in) > 0 {
				_ = objectKeys("{"+in, 0)
			}
		}()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("input %d: the lexer did not finish", i)
		}
	}
}

func TestObjectKeys(t *testing.T) {
	src := `{a: 1, "b-c": x, 'd': [1, 2, {z: 1}], e, ...rest, [computed]: 1, ` +
		`f() { return {no: 1} }, get g() { return 1 }, async h() {}, 7: 1, /* c */ i: /re,}/.test(s), ` +
		`j: "str,}", k: ` + "`t${ {m: 1} }`" + `, // tail }
		l: fn(1, {deep: 2}), "q\x2dr": 1}; var after = {notThis: 1};`
	got := strings.Join(objectKeys(src, 0), " ")
	want := "a b-c d e i j k l q-r"
	if got != want {
		t.Errorf("objectKeys = %q, want %q", got, want)
	}
	if got := objectKeys(`{}`, 0); len(got) != 0 {
		t.Errorf("empty object: %v", got)
	}
	if got := strings.Join(objectKeys(`x({ user_name , pass_word })`, 2), " "); got != "user_name pass_word" {
		t.Errorf("shorthand properties: %q", got)
	}
	// A block, not an object literal: nothing useful, and no panic.
	if got := objectKeys(`{ if (a) { b(); } return c; }`, 0); len(got) != 0 {
		t.Errorf("a code block gave keys %v", got)
	}
}

func TestUnescapeJS(t *testing.T) {
	cases := map[string]string{
		`plain`:                     "plain",
		`a\nb\tc\rd`:                "a\nb\tc\rd",
		`\x41\x2f`:                  "A/",
		bs + `u0041` + bs + `u00e9`: "Aé",
		bs + `u{1F600}!`:            "\U0001F600!",
		`\q\"\'\\`:                  `q"'\`,
		`trailing\`:                 `trailing\`,
		`\xZZ`:                      "xZZ",
		bs + `uZZZZ`:                "uZZZZ",
		bs + `u12`:                  "u12",
		`\x4`:                       "x4",
	}
	for in, want := range cases {
		if got := unescapeJS(in); got != want {
			t.Errorf("unescapeJS(%q) = %q, want %q", in, got, want)
		}
	}
}
