package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

const (
	t1 = "2026-12-01T08:00:00Z"
	t2 = "2026-12-01T08:05:00Z"
	t3 = "2026-12-01T08:10:00Z"
)

var k = []byte("k")

func sig(ts string, signs uint64, meaning string) Entry {
	e := NewSignature(ts, signs, "u.b", meaning)
	e.Name = "Bea Example"
	return e
}

func create(ts, rec string) Entry {
	return NewChange(ts, rec, "create", "u.a", "", []Field{{"qty", "5"}})
}

// build seals a list into ledger text and fills an empty signs_hash.
func build(list []Entry, key []byte) string {
	var done []Entry
	var b strings.Builder
	for _, e := range list {
		e.Seq = uint64(len(done) + 1)
		if e.Kind == "signature" && e.SignsHash == "" {
			if i := slices.IndexFunc(done, func(t Entry) bool { return t.Seq == e.SignsSeq }); i >= 0 {
				e.SignsHash = done[i].Hash
			}
		}
		prev := Zero
		if len(done) > 0 {
			prev = done[len(done)-1].Hash
		}
		e.Seal(prev, key)
		done = append(done, e)
		b.WriteString(e.Line() + "\n")
	}
	return b.String()
}

func base() []Entry { return []Entry{create(t1, "R1"), sig(t2, 1, "approval")} }

var testUsers = []User{{ID: "u.b", Name: "Bea Example"}}

// rules lists the rule IDs of the findings, with repeats next to each other removed.
func rules(text string, key []byte) []string {
	var r []string
	for _, f := range Verify(text, key, testUsers, nil).Findings {
		r = append(r, f.Rule)
	}
	return slices.Compact(r)
}

func TestSHA256AndHMACVectors(t *testing.T) {
	cases := []struct{ name, got, want string }{
		{"sha abc", hexSHA("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"sha empty", hexSHA(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"hmac rfc4231 case 2", MacOf([]byte("Jefe"), "what do ya want for nothing?"), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
		{"hmac rfc4231 case 1", MacOf(bytes.Repeat([]byte{0x0b}, 20), "Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, c.got, c.want)
		}
	}
}

func hexSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestPasswordHashWithFixedSalt(t *testing.T) {
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	a := PasswordHash(salt, "demo-only-1")
	// The same vector as the original's unit test.
	if got := hex.EncodeToString(a[:]); got != "25aeab00d80d84113b03e4a5585d61505ffe3aac384804a5f807e272ff3ef657" {
		t.Fatalf("got %s", got)
	}
	if PasswordHash(make([]byte, 16), "demo-only-1") == a {
		t.Fatal("a different salt must give a different hash")
	}
}

func TestConstantTimeEqual(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{{"abcd", "abcd", true}, {"abcd", "abce", false}, {"abc", "abcd", false}, {"", "", true}}
	for _, c := range cases {
		if ConstantTimeEqual(c.a, c.b) != c.want {
			t.Errorf("%q vs %q", c.a, c.b)
		}
	}
}

func TestQuoteEscapes(t *testing.T) {
	cases := map[string]string{
		"a\"b\\c\nd\te\x01f": `"a\"b\\c\nd\te\u0001f"`,
		"Größe":              `"Größe"`,
		"\b\f\r":             `"\b\f\r"`,
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestKeyOrderIsFixed(t *testing.T) {
	e := create(t1, "DEMO-1")
	e.Seq = 1
	e.Seal(Zero, k)
	line := e.Line()
	pos := -1
	for _, key := range []string{"seq", "ts", "kind", "record", "action", "actor", "reason", "fields", "prev", "hash", "mac"} {
		i := strings.Index(line, `"`+key+`"`)
		if i <= pos {
			t.Fatalf("key %s out of order in %s", key, line)
		}
		pos = i
	}
	s := NewSignature(t2, 1, "u.b", "approval")
	s.Seq = 2
	s.Seal(e.Hash, nil)
	if !strings.Contains(s.Line(), `,"signs_seq":1,"signs_hash":"","signer":"u.b","name":"","meaning":"approval","prev":`) {
		t.Fatal(s.Line())
	}
}

func TestFieldsAreSorted(t *testing.T) {
	e := NewChange(t1, "DEMO-1", "create", "u.a", "", []Field{{"z", "2"}, {"a", "1"}, {"m", "3"}})
	if !strings.Contains(e.Body(), `"fields":{"a":"1","m":"3","z":"2"}`) {
		t.Fatal(e.Body())
	}
}

func TestRoundTripParse(t *testing.T) {
	e := NewChange(t1, `DEMO "1"`, "modify", "u.a", "fix\\typo\n", []Field{{"note", "tab\there \x7f é"}})
	e.Seq = 4
	e.Seal(Zero, []byte("key"))
	back, err := ParseLine(e.Line())
	if err != nil || back.Line() != e.Line() || back.Reason != e.Reason || back.Record != e.Record {
		t.Fatalf("%v\n%s\n%s", err, back.Line(), e.Line())
	}
	s := NewSignature(t2, 4, "u.b", "review")
	s.Name = "Pat Example"
	s.Seal(e.Hash, nil)
	back, err = ParseLine(s.Line())
	if err != nil || back.Line() != s.Line() || back.HasMac {
		t.Fatalf("%v %s", err, back.Line())
	}
}

func TestParseLineErrors(t *testing.T) {
	cases := []struct{ line, want string }{
		{`[1]`, "not a JSON object"},
		{`{"seq":1`, "expected ',' at byte 8"},
		{`{"seq":1,"ts":"x`, "unterminated string"},
		{`{"kind":"other"}`, `unknown kind "other"`},
		{`{"kind":"change"}`, "keys missing, extra, or out of order"},
		{`{"seq":-1}`, "invalid value at byte 7"},
		{`{"seq":99999999999999999999}`, "number too large at byte 7"},
		{`{"a":"\q"}`, "invalid escape at byte 7"},
		{`{"a":"\ud800"}`, `unpaired surrogate in \u escape`},
		{`{"a":1} x`, "unexpected text at byte 8"},
	}
	for _, c := range cases {
		_, err := ParseLine(c.line)
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v, want %s", c.line, err, c.want)
		}
	}
}

func TestFormatUTC(t *testing.T) {
	cases := map[int64]string{
		0:                      "1970-01-01T00:00:00Z",
		1_835_395_200:          "2028-02-29T00:00:00Z",
		1_835_440_496:          "2028-02-29T12:34:56Z",
		1_835_395_200 + 86_400: "2028-03-01T00:00:00Z",
	}
	for secs, want := range cases {
		if got := FormatUTC(secs); got != want {
			t.Errorf("%d: got %s, want %s", secs, got, want)
		}
	}
}

func TestParseAt(t *testing.T) {
	cases := []struct {
		in string
		ok bool
	}{
		{"2028-02-29T23:59:59Z", true},
		{"2026-12-01T08:00:00Z", true},
		{"2027-02-29T00:00:00Z", false},
		{"2026-02-30T00:00:00Z", false},
		{"2026-13-01T00:00:00Z", false},
		{"2026-12-01 08:00:00Z", false},
		{"2026-12-01T08:00:00", false},
		{"2026-12-01T24:00:00Z", false},
		{"2026-12-01T08:60:00Z", false},
		{"2026-12-01T08:00:00+01:00", false},
		{"", false},
	}
	for _, c := range cases {
		_, err := ParseAt(c.in)
		if (err == nil) != c.ok {
			t.Errorf("%q: err %v", c.in, err)
		}
	}
}

func TestCleanFileHasNoFindings(t *testing.T) {
	rep := Verify(build(base(), k), k, testUsers, nil)
	if len(rep.Findings) != 0 || len(rep.Entries) != 2 || rep.Signatures() != 1 {
		t.Fatalf("%+v", rep.Findings)
	}
	if empty := Verify("", nil, nil, nil); len(empty.Findings) != 0 || empty.Head() != "0:"+Zero {
		t.Fatal("an empty ledger must be clean")
	}
}

// TestRules checks that each rule fires on its defect and only there.
func TestRules(t *testing.T) {
	plain := build(base(), nil)
	lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	relinked := func() string {
		e2, _ := ParseLine(lines[1])
		e2.Seal(strings.Repeat("ab", 32), nil)
		return lines[0] + "\n" + e2.Line() + "\n"
	}
	three := build([]Entry{create(t1, "R1"), create(t2, "R2"), sig(t3, 1, "review")}, nil)
	threeLines := strings.Split(three, "\n")
	wrongHash := sig(t2, 1, "approval")
	wrongHash.SignsHash = strings.Repeat("cd", 32)
	otherName := sig(t2, 1, "approval")
	otherName.Name = "Someone Else"
	unknown := sig(t2, 1, "approval")
	unknown.Signer = "u.zz"

	cases := []struct {
		name string
		text string
		key  []byte
		want []string
	}{
		{"LED001 bad json", plain + "not json\n", nil, []string{"LED001"}},
		{"LED001 no newline", strings.TrimSuffix(plain, "\n"), nil, []string{"LED001"}},
		{"LED001 swapped keys", strings.Replace(plain, `{"seq":1,"ts":"2026-12-01T08:00:00Z"`, `{"ts":"2026-12-01T08:00:00Z","seq":1`, 1), nil, []string{"LED001", "LED007"}},
		{"LED002 deleted line", threeLines[0] + "\n" + threeLines[2] + "\n", nil, []string{"LED002", "LED003"}},
		{"LED003 prev does not link", relinked(), nil, []string{"LED003"}},
		{"LED004 edited", strings.Replace(plain, `"qty":"5"`, `"qty":"9"`, 1), nil, []string{"LED004"}},
		{"LED005 backdated", build([]Entry{create(t2, "R1"), sig(t1, 1, "approval")}, nil), nil, []string{"LED005"}},
		{"LED006 wrong key", build(base(), k), []byte("other"), []string{"LED006"}},
		{"LED006 mac missing", plain, k, []string{"LED006"}},
		{"LED007 wrong signs_hash", build([]Entry{create(t1, "R1"), wrongHash}, nil), nil, []string{"LED012", "LED007"}},
		{"LED007 signs a signature", build([]Entry{create(t1, "R1"), sig(t2, 1, "approval"), sig(t3, 2, "review")}, nil), nil, []string{"LED007"}},
		{"LED007 points to no entry", build([]Entry{create(t1, "R1"), sig(t2, 1, "approval"), sig(t3, 9, "review")}, nil), nil, []string{"LED007"}},
		{"LED009 other name", build([]Entry{create(t1, "R1"), otherName}, nil), nil, []string{"LED009"}},
		{"LED009 unknown signer", build([]Entry{create(t1, "R1"), unknown}, nil), nil, []string{"LED009"}},
		{"LED010 no reason", build([]Entry{create(t1, "R1"), NewChange(t2, "R1", "modify", "u.a", "", nil), sig(t3, 2, "approval")}, nil), nil, []string{"LED010"}},
		{"LED010 create twice", build([]Entry{create(t1, "R1"), create(t2, "R1"), sig(t3, 2, "approval")}, nil), nil, []string{"LED010"}},
		{"LED010 never created", build([]Entry{NewChange(t1, "R9", "delete", "u.a", "gone", nil), sig(t2, 1, "approval")}, nil), nil, []string{"LED010"}},
		{"LED012 unsigned", build([]Entry{create(t1, "R1")}, nil), nil, []string{"LED012"}},
		{"clean", plain, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rules(c.text, c.key)
			if !slices.Equal(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestLED006WarningWithoutKey(t *testing.T) {
	rep := Verify(build(base(), k), nil, nil, nil)
	if len(rep.Findings) != 1 || rep.Findings[0].Rule != "LED006" || rep.Findings[0].Error {
		t.Fatalf("%+v", rep.Findings)
	}
}

func TestLED008SignatureFields(t *testing.T) {
	bad := sig(t2, 1, "maybe")
	bad.Name = ""
	n := 0
	for _, f := range Verify(build([]Entry{create(t1, "R1"), bad}, nil), nil, nil, nil).Findings {
		if f.Rule == "LED008" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("want 2 LED008 findings, got %d", n)
	}
}

func TestLED011Anchor(t *testing.T) {
	text := build(base(), nil)
	head := Verify(text, nil, nil, nil).Head()
	cases := []struct {
		anchor Anchor
		want   []string
	}{
		{Anchor{2, head[2:]}, nil},
		{Anchor{2, strings.Repeat("ef", 32)}, []string{"LED011"}},
		{Anchor{5, Zero}, []string{"LED011"}},
	}
	for _, c := range cases {
		var got []string
		for _, f := range Verify(text, nil, nil, &c.anchor).Findings {
			got = append(got, f.Rule)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("anchor %d: got %v, want %v", c.anchor.Seq, got, c.want)
		}
	}
	if !strings.HasPrefix(head, "2:") {
		t.Fatal(head)
	}
}

func TestLED009DebugQuote(t *testing.T) {
	other := sig(t2, 1, "approval")
	other.Name = "Some \"One\""
	f := Verify(build([]Entry{create(t1, "R1"), other}, nil), nil, testUsers, nil).Findings
	want := `name "Some \"One\"" differs from the users file name "Bea Example" for u.b`
	if len(f) != 1 || f[0].Msg != want {
		t.Fatalf("%+v", f)
	}
}

func TestFindingsSortBySeq(t *testing.T) {
	// LED012 is found last but has the lower seq, so it prints first.
	text := build([]Entry{create(t1, "R1"), create(t2, "R2"), sig(t3, 2, "approval")}, nil)
	f := Verify(text+"oops\n", nil, nil, nil).Findings
	if len(f) != 2 || f[0].Rule != "LED012" || f[0].Seq != 1 || f[1].Rule != "LED001" || f[1].Seq != 4 {
		t.Fatalf("%+v", f)
	}
}
