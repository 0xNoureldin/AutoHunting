package runner

import (
	"strconv"
	"strings"
)

// A small JavaScript lexer: just enough to find string literals reliably
// (skipping comments and regex literals, following "${...}" in template
// literals) and to read the keys of an object literal. Endpoints and
// parameter names are read from the literals it yields, which is what keeps
// them free of quotes, code and assignments.

// strLit is one string literal.
type strLit struct {
	Quote byte // '"', '\'' or '`'
	// Text is the unescaped content. In a template literal every "${...}"
	// has been replaced with "{var}".
	Text string
}

const (
	// maxLexDepth: how many times a literal that itself contains quotes
	// (JSON.parse('{"url":"/x"}'), HTML in a string) is lexed again.
	maxLexDepth = 2
	// maxTemplateLen: a backtick with no closing backtick this close is a
	// stray character (markdown, CSS), not the start of a template.
	maxTemplateLen = 512 << 10
	// maxObjectScan bounds how far objectKeys reads.
	maxObjectScan = 20000
)

// scanStringLiterals calls emit for every string literal in src, including
// the literals nested inside "${...}" and inside other literals.
func scanStringLiterals(src string, emit func(strLit)) {
	lx := &jsLexer{src: src, emit: emit}
	lx.code(0, false)
}

type jsLexer struct {
	src   string
	emit  func(strLit)
	depth int
	// stray counts backticks that turned out not to start a template; past
	// maxStrayTicks the text is not JavaScript and backticks are ignored.
	stray int
}

const maxStrayTicks = 64

// code lexes src from i. With inTemplate it stops at the "}" that closes
// the "${" it was entered for and returns its index; otherwise it runs to
// the end and returns len(src).
func (lx *jsLexer) code(i int, inTemplate bool) int {
	src := lx.src
	n := len(src)
	braces := 0
	last := -1 // index of the last significant byte
	for i < n {
		c := src[i]
		switch c {
		case ' ', '\t', '\n', '\r':
			i++
			continue
		case '/':
			if i+1 < n && src[i+1] == '/' {
				j := strings.IndexByte(src[i:], '\n')
				if j < 0 {
					return n
				}
				i += j + 1
				continue
			}
			if i+1 < n && src[i+1] == '*' {
				j := strings.Index(src[i+2:], "*/")
				if j < 0 {
					return n
				}
				i += j + 4
				continue
			}
			if regexAllowed(src, last) {
				if end, ok := skipRegex(src, i); ok {
					last = end - 1
					i = end
					continue
				}
			}
		case '"', '\'':
			if end, ok := skipQuoted(src, i); ok {
				lx.literal(c, src[i+1:end-1])
				last = end - 1
				i = end
				continue
			}
		case '`':
			if lx.stray < maxStrayTicks {
				if end, ok := lx.template(i); ok {
					last = end - 1
					i = end
					continue
				}
				lx.stray++
			}
		case '{':
			braces++
		case '}':
			if braces == 0 && inTemplate {
				return i
			}
			if braces > 0 {
				braces--
			}
		}
		last = i
		i++
	}
	return n
}

// template lexes the template literal whose backtick is at i and returns
// the index after its closing backtick.
func (lx *jsLexer) template(i int) (int, bool) {
	src := lx.src
	n := len(src)
	limit := i + maxTemplateLen
	if limit > n {
		limit = n
	}
	var b strings.Builder
	j := i + 1
	seg := j
	for j < limit {
		switch c := src[j]; {
		case c == '\\':
			j += 2
		case c == '`':
			b.WriteString(src[seg:j])
			lx.literal('`', b.String())
			return j + 1, true
		case c == '$' && j+1 < n && src[j+1] == '{':
			b.WriteString(src[seg:j])
			b.WriteString("{var}")
			end := lx.code(j+2, true)
			if end >= n {
				return 0, false
			}
			j = end + 1
			seg = j
		default:
			j++
		}
	}
	return 0, false
}

func (lx *jsLexer) literal(q byte, raw string) {
	text := raw
	if strings.IndexByte(raw, '\\') >= 0 {
		text = unescapeJS(raw)
	}
	lx.emit(strLit{Quote: q, Text: text})
	if lx.depth < maxLexDepth && len(text) >= 8 && strings.ContainsAny(text, "\"'`") {
		sub := &jsLexer{src: text, emit: lx.emit, depth: lx.depth + 1}
		sub.code(0, false)
	}
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

// regexAllowed reports whether a "/" after the significant byte at last
// starts a regex literal (as opposed to being a division).
func regexAllowed(src string, last int) bool {
	if last < 0 {
		return true
	}
	c := src[last]
	if strings.IndexByte("(,=:[!&|?{;+-*%<>~^", c) >= 0 {
		return true
	}
	if isIdentByte(c) {
		k := last
		for k >= 0 && isIdentByte(src[k]) {
			k--
		}
		switch src[k+1 : last+1] {
		case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "instanceof", "yield", "await":
			return true
		}
	}
	return false
}

// skipRegex returns the index after the regex literal (flags included) that
// starts at src[i] == '/'. A regex literal cannot span lines.
func skipRegex(src string, i int) (int, bool) {
	n := len(src)
	inClass := false
	for j := i + 1; j < n; j++ {
		switch c := src[j]; {
		case c == '\\':
			j++
		case c == '\n' || c == '\r':
			return 0, false
		case c == '[':
			inClass = true
		case c == ']':
			inClass = false
		case c == '/' && !inClass:
			j++
			for j < n && isIdentByte(src[j]) {
				j++
			}
			return j, true
		}
	}
	return 0, false
}

// skipQuoted returns the index after the '...' or "..." literal that starts
// at src[i]. Such a literal cannot span lines (a backslash-newline can).
func skipQuoted(src string, i int) (int, bool) {
	q := src[i]
	n := len(src)
	for j := i + 1; j < n; j++ {
		switch c := src[j]; {
		case c == '\\':
			j++
		case c == q:
			return j + 1, true
		case c == '\n' || c == '\r':
			return 0, false
		}
	}
	return 0, false
}

// skipTemplate returns the index after the template literal at src[i].
func skipTemplate(src string, i, limit int) int {
	j := i + 1
	for j < limit {
		switch c := src[j]; {
		case c == '\\':
			j += 2
		case c == '`':
			return j + 1
		case c == '$' && j+1 < limit && src[j+1] == '{':
			j = skipCode(src, j+2, limit, false) + 1
		default:
			j++
		}
	}
	return limit
}

// skipCode scans code from i and returns the index of the first closing
// bracket that was not opened after i (or of the first top-level comma,
// with stopAtComma), or limit.
func skipCode(src string, i, limit int, stopAtComma bool) int {
	if limit > len(src) {
		limit = len(src)
	}
	depth := 0
	last := byte(':')
	for i < limit {
		c := src[i]
		switch c {
		case ' ', '\t', '\n', '\r':
			i++
			continue
		case '"', '\'':
			if end, ok := skipQuoted(src, i); ok {
				i, last = end, c
				continue
			}
		case '`':
			i, last = skipTemplate(src, i, limit), c
			continue
		case '/':
			if i+1 < limit && src[i+1] == '/' {
				j := strings.IndexByte(src[i:limit], '\n')
				if j < 0 {
					return limit
				}
				i += j + 1
				continue
			}
			if i+1 < limit && src[i+1] == '*' {
				j := strings.Index(src[i+2:limit], "*/")
				if j < 0 {
					return limit
				}
				i += j + 4
				continue
			}
			if strings.IndexByte("(,=:[!&|?{;", last) >= 0 {
				if end, ok := skipRegex(src, i); ok && end <= limit {
					i, last = end, '/'
					continue
				}
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ',':
			if depth == 0 && stopAtComma {
				return i
			}
		}
		last = c
		i++
	}
	return limit
}

func skipSpaceAndComments(src string, i, limit int) int {
	for i < limit {
		switch c := src[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < limit && src[i+1] == '/':
			j := strings.IndexByte(src[i:limit], '\n')
			if j < 0 {
				return limit
			}
			i += j + 1
		case c == '/' && i+1 < limit && src[i+1] == '*':
			j := strings.Index(src[i+2:limit], "*/")
			if j < 0 {
				return limit
			}
			i += j + 4
		default:
			return i
		}
	}
	return limit
}

// objectKeys returns the top-level property names of the object literal
// that starts at src[open] == '{': {a: 1, "b": x, c} gives a, b, c.
// Methods, computed keys and spreads are skipped.
func objectKeys(src string, open int) []string {
	limit := open + maxObjectScan
	if limit > len(src) {
		limit = len(src)
	}
	var keys []string
	i := open + 1
	for i < limit {
		i = skipSpaceAndComments(src, i, limit)
		if i >= limit {
			break
		}
		c := src[i]
		if c == '}' {
			break
		}
		if c == ',' {
			i++
			continue
		}
		key := ""
		switch {
		case c == '"' || c == '\'':
			end, ok := skipQuoted(src, i)
			if !ok || end > limit {
				return keys
			}
			key = src[i+1 : end-1]
			if strings.IndexByte(key, '\\') >= 0 {
				key = unescapeJS(key)
			}
			i = end
		case isIdentStart(c):
			j := i
			for j < limit && isIdentByte(src[j]) {
				j++
			}
			key = src[i:j]
			i = j
		case c == '.' && strings.HasPrefix(src[i:limit], "..."):
			i = skipCode(src, i+3, limit, true)
			continue
		case c == '[':
			i = skipCode(src, i+1, limit, false) + 1
		case c >= '0' && c <= '9':
			for i < limit && (isIdentByte(src[i]) || src[i] == '.') {
				i++
			}
		default:
			return keys
		}
		i = skipSpaceAndComments(src, i, limit)
		if i >= limit {
			break
		}
		switch src[i] {
		case ':':
			if key != "" {
				keys = append(keys, key)
			}
			i = skipCode(src, i+1, limit, true)
		case ',', '}':
			if key != "" { // shorthand property
				keys = append(keys, key)
			}
		case '(':
			i = skipCode(src, i, limit, true) // method
		default:
			switch key {
			case "get", "set", "async", "static":
				i = skipCode(src, i, limit, true) // accessor / async method
			default:
				return keys
			}
		}
	}
	return keys
}

// unescapeJS resolves the escape sequences of a JavaScript string literal.
func unescapeJS(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch e := s[i]; e {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case '\n':
			// line continuation
		case '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
		case 'x':
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteRune(rune(v))
					i += 2
					continue
				}
			}
			b.WriteByte(e)
		case 'u':
			if i+1 < len(s) && s[i+1] == '{' {
				if end := strings.IndexByte(s[i+2:], '}'); end > 0 && end <= 6 {
					if v, err := strconv.ParseUint(s[i+2:i+2+end], 16, 32); err == nil {
						b.WriteRune(rune(v))
						i += 2 + end
						continue
					}
				}
			} else if i+4 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i += 4
					continue
				}
			}
			b.WriteByte(e)
		default:
			b.WriteByte(e)
		}
	}
	return b.String()
}
