package ledger

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// DemoKey is the synthetic sample key. It is not a secret.
var DemoKey = []byte("demo-key-not-secret")

// DemoCase is one file of the demo and the error rule IDs it must give.
type DemoCase struct {
	Name, Body, Expected string
}

// Reseal recomputes prev, hash, and, with a key, mac for every entry. Without a key
// the old mac stays, as an attacker without the key would leave it. With relink,
// signatures follow the new hash of their target.
func Reseal(entries []Entry, key []byte, relink bool) {
	prev := Zero
	for i := range entries {
		e := &entries[i]
		if relink && e.Kind == "signature" {
			if j := slices.IndexFunc(entries[:i], func(t Entry) bool { return t.Seq == e.SignsSeq }); j >= 0 {
				e.SignsHash = entries[j].Hash
			}
		}
		oldMac, oldHas := e.Mac, e.HasMac
		e.Seal(prev, key)
		if key == nil {
			e.Mac, e.HasMac = oldMac, oldHas
		}
		prev = e.Hash
	}
}

func linesOf(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.Line() + "\n")
	}
	return b.String()
}

// BuildGood writes users.json and good.jsonl in dir through the same checks as add and sign.
func BuildGood(dir string) (usersPath, goodPath string, err error) {
	usersPath, goodPath = filepath.Join(dir, "users.json"), filepath.Join(dir, "good.jsonl")
	// Start fresh; a missing file is fine.
	os.Remove(usersPath)
	os.Remove(goodPath)
	if err = AddUser(usersPath, "u.demo1", "Sam Sample", "demo-only-1"); err != nil {
		return
	}
	if err = AddUser(usersPath, "u.demo2", "Pat Example", "demo-only-2"); err != nil {
		return
	}
	users, err := LoadUsers(usersPath)
	if err != nil {
		return
	}
	if err = os.WriteFile(goodPath, nil, 0o644); err != nil {
		return
	}
	b1, b2 := "DEMO-BATCH-1001", "DEMO-BATCH-1002"
	chg := func(ts, record, action, reason string, fields ...Field) func() error {
		return func() error {
			_, err := AppendChecked(goodPath, DemoKey, nil, NewChange(ts, record, action, "u.demo1", reason, fields))
			return err
		}
	}
	sig := func(ts string, seq uint64, user, pw, meaning string) func() error {
		return func() error {
			_, err := Sign(goodPath, users, pw, NewSignature(ts, seq, user, meaning), DemoKey)
			return err
		}
	}
	steps := []func() error{
		chg("2026-12-01T08:00:00Z", b1, "create", "", Field{"qty", "500"}, Field{"status", "open"}),
		sig("2026-12-01T08:05:00Z", 1, "u.demo2", "demo-only-2", "approval"),
		chg("2026-12-01T08:30:00Z", b2, "create", "", Field{"qty", "200"}, Field{"status", "open"}),
		chg("2026-12-01T09:00:00Z", b1, "modify", "count corrected after scrap", Field{"qty", "480"}),
		chg("2026-12-01T09:15:00Z", b2, "delete", "duplicate batch entry"),
		chg("2026-12-01T09:20:00Z", b1, "modify", "inspection passed", Field{"status", "released"}),
		sig("2026-12-01T10:00:00Z", 6, "u.demo2", "demo-only-2", "approval"),
		sig("2026-12-01T10:05:00Z", 5, "u.demo1", "demo-only-1", "authorship"),
	}
	for _, step := range steps {
		if err = step(); err != nil {
			return
		}
	}
	return
}

// TamperedCases makes the good file and its seven tampered copies from the good text.
func TamperedCases(text string) ([]DemoCase, []Entry, error) {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	entries := make([]Entry, len(lines))
	for i, l := range lines {
		e, err := ParseLine(strings.TrimSuffix(l, "\r"))
		if err != nil {
			return nil, nil, err
		}
		entries[i] = e
	}
	if len(entries) < 8 {
		return nil, nil, fmt.Errorf("the good ledger needs 8 entries, found %d", len(entries))
	}
	variant := func(change func(es []Entry), key []byte) string {
		es := slices.Clone(entries)
		change(es)
		Reseal(es, key, true)
		return linesOf(es)
	}
	deleted := slices.Delete(slices.Clone(lines), 3, 4)
	return []DemoCase{
		{"good.jsonl", text, ""},
		{"edited.jsonl", strings.Replace(text, `"qty":"200"`, `"qty":"900"`, 1), "LED004"},
		{"deleted_line.jsonl", strings.Join(deleted, "\n") + "\n", "LED002 LED003"},
		{"rechained.jsonl", variant(func(es []Entry) { es[0].Fields = []Field{{"qty", "5000"}, {"status", "open"}} }, nil), "LED006"},
		{"moved_signature.jsonl", variant(func(es []Entry) { es[1].SignsSeq = 3 }, nil), "LED006 LED007"},
		{"backdated.jsonl", variant(func(es []Entry) { es[4].TS = "2026-12-01T08:45:00Z" }, DemoKey), "LED005"},
		{"no_reason.jsonl", variant(func(es []Entry) { es[3].Reason = "" }, DemoKey), "LED010"},
		{"truncated.jsonl", text[:len(text)-20], "LED001"},
	}, entries, nil
}

// ErrorRules is the sorted, distinct list of error rule IDs, joined by spaces.
func (r Report) ErrorRules() string {
	var ids []string
	for _, f := range r.Findings {
		if f.Error {
			ids = append(ids, f.Rule)
		}
	}
	slices.Sort(ids)
	return strings.Join(slices.Compact(ids), " ")
}

// Summary is the demo block of one file: an OK line, or the first finding of
// each rule (errors before warnings).
func (r Report) Summary(name string) string {
	var b strings.Builder
	if len(r.Findings) == 0 {
		head := ""
		if n := len(r.Entries); n > 0 {
			last := r.Entries[n-1]
			head = fmt.Sprintf("%d:%s...", last.Seq, last.Hash[:min(4, len(last.Hash))])
		}
		fmt.Fprintf(&b, "%-22s%-10s%d entries, %d signatures, head %s\n", name, "OK", len(r.Entries), r.Signatures(), head)
	}
	var seen []string
	for _, wantErr := range []bool{true, false} {
		for _, f := range r.Findings {
			if f.Error != wantErr || slices.Contains(seen, f.Rule) {
				continue
			}
			label := strings.Repeat(" ", 32)
			if len(seen) == 0 {
				label = fmt.Sprintf("%-22s%-10s", name, "TAMPERED")
			}
			seen = append(seen, f.Rule)
			note := ""
			if !f.Error {
				note = " (warning)"
			}
			fmt.Fprintf(&b, "%s%s seq %d: %s%s\n", label, f.Rule, f.Seq, f.Msg, note)
		}
	}
	return b.String()
}

// RunDemo builds the good ledger in dir, writes the tampered copies, verifies
// each one, and returns the printed text. ok is true when every file gives
// exactly its expected rule IDs.
func RunDemo(dir string) (out string, ok bool, err error) {
	if err = os.MkdirAll(dir, 0o755); err != nil {
		return "", false, fmt.Errorf("cannot create %s: %v", dir, err)
	}
	usersPath, goodPath, err := BuildGood(dir)
	if err != nil {
		return "", false, err
	}
	users, err := LoadUsers(usersPath)
	if err != nil {
		return "", false, err
	}
	text, err := ReadLedger(goodPath)
	if err != nil {
		return "", false, err
	}
	cases, entries, err := TamperedCases(text)
	if err != nil {
		return "", false, err
	}
	var b strings.Builder
	ok = true
	for _, c := range cases {
		p := filepath.Join(dir, c.Name)
		if err = os.WriteFile(p, []byte(c.Body), 0o644); err != nil {
			return "", false, fmt.Errorf("cannot write %s: %v", p, err)
		}
		rep := Verify(c.Body, DemoKey, users, nil)
		got := rep.ErrorRules()
		// Expected rule IDs compare on errors; the good file must have no findings at all.
		caseOK := got == c.Expected && (c.Expected != "" || len(rep.Findings) == 0)
		ok = ok && caseOK
		b.WriteString(rep.Summary(c.Name))
		if !caseOK {
			fmt.Fprintf(&b, "%32sUNEXPECTED: expected [%s], got [%s]\n", "", c.Expected, got)
		}
	}
	b.WriteString("\n" + Show(entries, "DEMO-BATCH-1001"))
	verdict := "every file gave exactly its expected rule IDs"
	if !ok {
		verdict = "MISMATCH, see the UNEXPECTED lines"
	}
	fmt.Fprintf(&b, "\ndemo: %s\n", verdict)
	return b.String(), ok, nil
}
