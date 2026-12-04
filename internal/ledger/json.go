package ledger

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Value is one parsed JSON value. Objects keep their keys in file order,
// because verify checks the key order of each line.
type Value struct {
	Kind  ValueKind
	Str   string
	Num   uint64
	Keys  []string
	Vals  []Value
	Items []Value
}

// ValueKind names the JSON types that the ledger format uses.
type ValueKind int

const (
	KindOther ValueKind = iota // true, false, null
	KindStr
	KindNum
	KindObj
	KindArr
)

// Get returns the first value with the key and true, or false when the key is absent.
func (v Value) Get(key string) (Value, bool) {
	for i, k := range v.Keys {
		if k == key {
			return v.Vals[i], true
		}
	}
	return Value{}, false
}

// GetStr returns a string member or an error with the key name.
func (v Value) GetStr(key string) (string, error) {
	if x, ok := v.Get(key); ok && x.Kind == KindStr {
		return x.Str, nil
	}
	return "", fmt.Errorf("%q must be a string", key)
}

// GetNum returns a whole-number member or an error with the key name.
func (v Value) GetNum(key string) (uint64, error) {
	if x, ok := v.Get(key); ok && x.Kind == KindNum {
		return x.Num, nil
	}
	return 0, fmt.Errorf("%q must be a whole number", key)
}

// ParseJSON reads one JSON value. Numbers are unsigned integers only.
func ParseJSON(text string) (Value, error) {
	p := &parser{b: text}
	v, err := p.value()
	if err != nil {
		return Value{}, err
	}
	p.ws()
	if p.i != len(p.b) {
		return Value{}, fmt.Errorf("unexpected text at byte %d", p.i)
	}
	return v, nil
}

// Quote writes s as a JSON string. It escapes the quote, the backslash, and
// control characters, and keeps all other text as UTF-8.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

type parser struct {
	b string
	i int
}

func (p *parser) peek() (byte, bool) {
	if p.i < len(p.b) {
		return p.b[p.i], true
	}
	return 0, false
}

func (p *parser) ws() {
	for p.i < len(p.b) && strings.IndexByte(" \t\n\r", p.b[p.i]) >= 0 {
		p.i++
	}
}

func (p *parser) eat(c byte) error {
	p.ws()
	if x, ok := p.peek(); !ok || x != c {
		return fmt.Errorf("expected '%c' at byte %d", c, p.i)
	}
	p.i++
	return nil
}

// closed is true at the end bracket. Otherwise it expects a comma before every item but the first.
func (p *parser) closed(end byte, first bool) (bool, error) {
	p.ws()
	if x, ok := p.peek(); ok && x == end {
		p.i++
		return true, nil
	}
	if !first {
		if err := p.eat(','); err != nil {
			return false, err
		}
	}
	return false, nil
}

func (p *parser) value() (Value, error) {
	p.ws()
	c, ok := p.peek()
	switch {
	case ok && c == '{':
		p.i++
		obj := Value{Kind: KindObj}
		for {
			done, err := p.closed('}', len(obj.Keys) == 0)
			if err != nil || done {
				return obj, err
			}
			p.ws()
			k, err := p.str()
			if err != nil {
				return obj, err
			}
			if err := p.eat(':'); err != nil {
				return obj, err
			}
			v, err := p.value()
			if err != nil {
				return obj, err
			}
			obj.Keys = append(obj.Keys, k)
			obj.Vals = append(obj.Vals, v)
		}
	case ok && c == '[':
		p.i++
		arr := Value{Kind: KindArr}
		for {
			done, err := p.closed(']', len(arr.Items) == 0)
			if err != nil || done {
				return arr, err
			}
			v, err := p.value()
			if err != nil {
				return arr, err
			}
			arr.Items = append(arr.Items, v)
		}
	case ok && c == '"':
		s, err := p.str()
		return Value{Kind: KindStr, Str: s}, err
	case ok && c >= '0' && c <= '9':
		start := p.i
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
		n, err := strconv.ParseUint(p.b[start:p.i], 10, 64)
		if err != nil {
			return Value{}, fmt.Errorf("number too large at byte %d", start)
		}
		return Value{Kind: KindNum, Num: n}, nil
	}
	for _, lit := range []string{"true", "false", "null"} {
		if strings.HasPrefix(p.b[p.i:], lit) {
			p.i += len(lit)
			return Value{Kind: KindOther}, nil
		}
	}
	return Value{}, fmt.Errorf("invalid value at byte %d", p.i)
}

func (p *parser) str() (string, error) {
	if c, ok := p.peek(); !ok || c != '"' {
		return "", fmt.Errorf("expected a string at byte %d", p.i)
	}
	p.i++
	var out []byte
	for {
		c, ok := p.peek()
		if !ok {
			return "", fmt.Errorf("unterminated string")
		}
		p.i++
		switch {
		case c == '"':
			if !utf8.Valid(out) {
				return "", fmt.Errorf("invalid UTF-8 in string")
			}
			return string(out), nil
		case c == '\\':
			e, ok := p.peek()
			if !ok {
				return "", fmt.Errorf("unterminated string")
			}
			p.i++
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, err := p.unicodeEscape()
				if err != nil {
					return "", err
				}
				out = utf8.AppendRune(out, r)
			default:
				return "", fmt.Errorf("invalid escape at byte %d", p.i-1)
			}
		case c < 0x20:
			return "", fmt.Errorf("control character in string at byte %d", p.i-1)
		default:
			out = append(out, c)
		}
	}
}

// unicodeEscape reads the 4 hex digits after \u, and a low surrogate when the first is a high one.
func (p *parser) unicodeEscape() (rune, error) {
	cp, err := p.hex4()
	if err != nil {
		return 0, err
	}
	if cp >= 0xD800 && cp < 0xDC00 {
		if !strings.HasPrefix(p.b[p.i:], `\u`) {
			return 0, fmt.Errorf(`unpaired surrogate in \u escape`)
		}
		p.i += 2
		lo, err := p.hex4()
		if err != nil {
			return 0, err
		}
		if lo < 0xDC00 || lo >= 0xE000 {
			return 0, fmt.Errorf(`unpaired surrogate in \u escape`)
		}
		cp = 0x10000 + (cp-0xD800)<<10 + (lo - 0xDC00)
	}
	if cp >= 0xD800 && cp < 0xE000 {
		return 0, fmt.Errorf(`invalid \u escape`)
	}
	return rune(cp), nil
}

func (p *parser) hex4() (uint32, error) {
	if p.i+4 > len(p.b) {
		return 0, fmt.Errorf(`short \u escape`)
	}
	h := p.b[p.i : p.i+4]
	n, err := strconv.ParseUint(h, 16, 32)
	if err != nil || strings.ContainsAny(h, "+-") {
		return 0, fmt.Errorf(`invalid \u escape`)
	}
	p.i += 4
	return uint32(n), nil
}
