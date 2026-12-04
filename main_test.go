package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/audit-trail-ledger-go/internal/ledger"
)

const (
	t1      = "2026-12-01T08:00:00Z"
	t2      = "2026-12-01T08:05:00Z"
	t3      = "2026-12-01T08:10:00Z"
	demoKey = "demo-key-not-secret"
)

// cli runs one command in process and returns the exit code, stdout, and stderr.
func cli(stdin, key string, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, key, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func mustOK(t *testing.T, args ...string) string {
	t.Helper()
	code, out, errOut := cli("", "", args...)
	if code != 0 {
		t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
	}
	return out
}

// readText reads a file with CRLF changed to LF, so a CRLF checkout does not matter.
func readText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func lineCount(t *testing.T, path string) int {
	return strings.Count(readText(t, path), "\n")
}

// copyText writes a golden or sample file to a temp folder with LF line ends.
func copyText(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	if err := os.WriteFile(dst, []byte(readText(t, src)), 0o644); err != nil {
		t.Fatal(err)
	}
	return dst
}

// setup makes a ledger with one created record and a users file with two users.
func setup(t *testing.T) (ledgerPath, usersPath string) {
	d := t.TempDir()
	ledgerPath, usersPath = filepath.Join(d, "l.jsonl"), filepath.Join(d, "users.json")
	mustOK(t, "init", ledgerPath)
	for _, u := range [][3]string{{"u.t1", "Test One", "pw-one\n"}, {"u.t2", "Test Two", "pw-two\n"}} {
		if code, _, e := cli(u[2], "", "user", "add", usersPath, "--id", u[0], "--name", u[1], "--password-stdin"); code != 0 {
			t.Fatal(e)
		}
	}
	mustOK(t, "add", ledgerPath, "--actor", "u.t1", "--action", "create", "--record", "DEMO-1", "--field", "qty=5", "--at", t1)
	return
}

func sign(l, u, user, seq, pw string) (int, string, string) {
	return cli(pw, "", "sign", l, "--users", u, "--user", user, "--seq", seq, "--meaning", "approval", "--password-stdin", "--at", t2)
}

// demoBlock cuts the lines of one file out of the golden demo output.
func demoBlock(t *testing.T, name string) string {
	var b strings.Builder
	in := false
	for _, line := range strings.SplitAfter(readText(t, "golden/demo-output.txt"), "\n") {
		switch {
		case strings.HasPrefix(line, name+" "):
			in = true
		case in && !strings.HasPrefix(line, "    "):
			in = false
		}
		if in {
			b.WriteString(line)
		}
	}
	if b.Len() == 0 {
		t.Fatalf("no block for %s in the golden demo output", name)
	}
	return b.String()
}

// --- Golden tests: port output equals the files in golden/ ---

func TestGoldenVerifyCases(t *testing.T) {
	users, err := ledger.LoadUsers("golden/users.json")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		render func(ledger.Report) string
		want   string
	}{
		{"good.jsonl", ledger.Report.Text, readText(t, "golden/good.verify.txt")},
		{"edited.jsonl", func(r ledger.Report) string { return r.JSON("edited.jsonl") + "\n" }, readText(t, "golden/edited.verify.json")},
		{"good.jsonl", func(r ledger.Report) string { return r.Summary("good.jsonl") }, demoBlock(t, "good.jsonl")},
		{"edited.jsonl", func(r ledger.Report) string { return r.Summary("edited.jsonl") }, demoBlock(t, "edited.jsonl")},
		{"deleted_line.jsonl", func(r ledger.Report) string { return r.Summary("deleted_line.jsonl") }, demoBlock(t, "deleted_line.jsonl")},
		{"truncated.jsonl", func(r ledger.Report) string { return r.Summary("truncated.jsonl") }, demoBlock(t, "truncated.jsonl")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep := ledger.Verify(readText(t, "golden/"+c.name), []byte(demoKey), users, nil)
			if got := c.render(rep); got != c.want {
				t.Fatalf("got:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

func TestGoldenDemoOutput(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	code, out, errOut := cli("", "", "demo", dir)
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if want := readText(t, "golden/demo-output.txt"); out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	// The demo builds the same ledger text as the committed sample of the original.
	if got, want := readText(t, filepath.Join(dir, "good.jsonl")), readText(t, "golden/good.jsonl"); got != want {
		t.Fatal("demo good.jsonl differs from golden/good.jsonl")
	}
	// Running again in the same folder works.
	if code, _, _ := cli("", "", "demo", dir); code != 0 {
		t.Fatalf("second run: exit %d", code)
	}
}

// --- Writes ---

func TestInitRefusesExistingFile(t *testing.T) {
	l := filepath.Join(t.TempDir(), "l.jsonl")
	for i, want := range []int{0, 2} {
		if code, _, _ := cli("", "", "init", l); code != want {
			t.Fatalf("run %d: exit %d, want %d", i, code, want)
		}
	}
}

func TestAddCreateModifyDelete(t *testing.T) {
	l, _ := setup(t)
	mustOK(t, "add", l, "--actor", "u.t1", "--action", "modify", "--record", "DEMO-1", "--field", "qty=4", "--reason", "recount", "--at", t2)
	mustOK(t, "add", l, "--actor", "u.t1", "--action", "delete", "--record", "DEMO-1", "--reason", "entered twice", "--at", t3)
	if n := lineCount(t, l); n != 3 || !strings.Contains(readText(t, l), `"action":"delete"`) {
		t.Fatalf("%d lines", n)
	}
	code, out, _ := cli("", "", "verify", l)
	if code != 0 || !strings.Contains(out, "LED012") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestAddRefusals(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"modify without reason", []string{"--action", "modify", "--field", "qty=4"}, "LED010"},
		{"create of existing record", []string{"--action", "create"}, "LED010"},
		{"field twice", []string{"--action", "modify", "--reason", "r", "--field", "a=1", "--field", "a=2"}, "given twice"},
		{"field without =", []string{"--action", "modify", "--reason", "r", "--field", "abc"}, "must be k=v"},
		{"bad action", []string{"--action", "rename"}, "--action must be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, _ := setup(t)
			args := append([]string{"add", l, "--actor", "u.t1", "--record", "DEMO-1", "--at", t2}, c.args...)
			code, _, errOut := cli("", "", args...)
			if code != 2 || !strings.Contains(errOut, c.want) {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			if n := lineCount(t, l); n != 1 {
				t.Fatalf("the file changed: %d lines", n)
			}
		})
	}
}

func TestSignOK(t *testing.T) {
	l, u := setup(t)
	if code, _, e := sign(l, u, "u.t1", "1", "pw-one\n"); code != 0 {
		t.Fatal(e)
	}
	code, out, _ := cli("", "", "verify", l, "--users", u)
	if code != 0 || !strings.HasPrefix(out, "OK: 2 entries, 1 signatures, 0 errors, 0 warnings") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestSignRefusals(t *testing.T) {
	cases := []struct{ name, user, pw, want string }{
		{"wrong password", "u.t1", "pw-two\n", "wrong password"},
		{"unknown user", "u.nobody", "pw-one\n", "unknown user"},
		{"no password", "u.t1", "", "--password-stdin"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, u := setup(t)
			code, _, errOut := sign(l, u, c.user, "1", c.pw)
			if code != 2 || !strings.Contains(errOut, c.want) {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			if n := lineCount(t, l); n != 1 {
				t.Fatalf("the file changed: %d lines", n)
			}
		})
	}
}

func TestSignSameSeqTwiceIsRefused(t *testing.T) {
	l, u := setup(t)
	if code, _, _ := sign(l, u, "u.t1", "1", "pw-one\n"); code != 0 {
		t.Fatal("first signature failed")
	}
	code, _, errOut := sign(l, u, "u.t1", "1", "pw-one\n")
	if code != 2 || !strings.Contains(errOut, "already signed") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	// A second person may still sign the same entry.
	if code, _, e := sign(l, u, "u.t2", "1", "pw-two\n"); code != 0 {
		t.Fatal(e)
	}
}

func TestAppendToBrokenLedgerIsRefused(t *testing.T) {
	l, _ := setup(t)
	text := strings.Replace(readText(t, l), `"qty":"5"`, `"qty":"50"`, 1)
	os.WriteFile(l, []byte(text), 0o644)
	code, _, errOut := cli("", "", "add", l, "--actor", "u.t1", "--action", "create", "--record", "DEMO-2", "--at", t2)
	if code != 2 || !strings.Contains(errOut, "LED004") || readText(t, l) != text {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestUserAddRefusesReusedID(t *testing.T) {
	_, u := setup(t)
	code, _, errOut := cli("x\n", "", "user", "add", u, "--id", "u.t1", "--name", "Other Person", "--password-stdin")
	if code != 2 || !strings.Contains(errOut, "already exists") || strings.Contains(readText(t, u), `x"`) {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestSealedLedgerNeedsKeyAndPassword(t *testing.T) {
	l := copyText(t, "samples/good.jsonl")
	signAs := func(user, at, pw, key string) (int, string, string) {
		return cli(pw, key, "sign", l, "--users", "samples/users.json", "--user", user, "--seq", "3",
			"--meaning", "review", "--password-stdin", "--at", at)
	}
	if code, _, e := signAs("u.demo2", "2026-12-01T11:00:00Z", "demo-only-2\n", demoKey); code != 0 {
		t.Fatal(e)
	}
	// Without the key, a sealed ledger refuses the write.
	code, _, errOut := signAs("u.demo1", "2026-12-01T11:05:00Z", "demo-only-1\n", "")
	if code != 2 || !strings.Contains(errOut, "LED006") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

// --- Reads ---

func TestSampleVerifiesWithKeyAndUsers(t *testing.T) {
	g := copyText(t, "samples/good.jsonl")
	cases := []struct {
		key, contains string
		code          int
	}{
		{demoKey, "OK: 8 entries, 3 signatures, 0 errors, 0 warnings, head 8:", 0},
		{"", "LED006 warning", 0},
		{"wrong-key", "LED006 error", 1},
	}
	for _, c := range cases {
		code, out, _ := cli("", c.key, "verify", g, "--users", "samples/users.json")
		if code != c.code || !strings.Contains(out, c.contains) {
			t.Errorf("key %q: exit %d\n%s", c.key, code, out)
		}
	}
}

func TestVerifyJSONShape(t *testing.T) {
	l := copyText(t, "golden/edited.jsonl")
	code, out, _ := cli("", demoKey, "verify", "--format", "json", l)
	out = strings.TrimSpace(out)
	if code != 1 || !strings.HasPrefix(out, `{"file":`) ||
		!strings.Contains(out, `"ok":false,"entries":8,"signatures":3,"errors":1,"warnings":0,"head":"8:`) ||
		!strings.HasSuffix(out, `"findings":[{"rule":"LED004","severity":"error","seq":3,"message":"hash does not match content"}]}`) {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestShowPrintsSignatureManifestation(t *testing.T) {
	l, u := setup(t)
	sign(l, u, "u.t1", "1", "pw-one\n")
	want := "history of DEMO-1:\n  seq 1 2026-12-01T08:00:00Z create by u.t1: qty=5\n" +
		"  seq 2 SIGNED by Test One (u.t1) at 2026-12-01T08:05:00Z - meaning: approval\n"
	if got := mustOK(t, "show", l, "--record", "DEMO-1"); got != want {
		t.Fatalf("got:\n%s", got)
	}
}

func TestExportCSV(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(mustOK(t, "export", copyText(t, "samples/good.jsonl"), "--format", "csv"), "\n"), "\n")
	checks := []struct {
		i      int
		prefix string
	}{
		{0, "seq,ts,kind,record,action,actor,reason,fields,signer,meaning,hash"},
		{1, "1,2026-12-01T08:00:00Z,change,DEMO-BATCH-1001,create,u.demo1,,qty=500;status=open,,,"},
		{2, "2,2026-12-01T08:05:00Z,signature,DEMO-BATCH-1001,,,,,u.demo2,approval,"},
	}
	if len(lines) != 9 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, c := range checks {
		if !strings.HasPrefix(lines[c.i], c.prefix) {
			t.Errorf("line %d: %s", c.i, lines[c.i])
		}
	}
}

func TestHeadAndAnchor(t *testing.T) {
	l, _ := setup(t)
	head := strings.TrimSpace(mustOK(t, "head", l))
	n, h, _ := strings.Cut(head, ":")
	if n != "1" || len(h) != 64 || strings.ToLower(h) != h {
		t.Fatal(head)
	}
	cases := []struct {
		anchor string
		code   int
	}{
		{head, 0},
		{"1:" + strings.Repeat("0", 64), 1},
		{"1:xyz", 2},
		{strings.ToUpper(head), 0},
	}
	for _, c := range cases {
		if code, out, _ := cli("", "", "verify", l, "--anchor", c.anchor); code != c.code {
			t.Errorf("anchor %s: exit %d\n%s", c.anchor, code, out)
		}
	}
}

func TestHeadRefusesUnreadableLedger(t *testing.T) {
	l := copyText(t, "golden/truncated.jsonl")
	if code, _, errOut := cli("", "", "head", l); code != 2 || !strings.Contains(errOut, "run verify") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

// --- Input errors and exit codes ---

func TestExitCodes(t *testing.T) {
	l, u := setup(t)
	sign(l, u, "u.t1", "1", "pw-one\n")
	tampered := filepath.Join(t.TempDir(), "t.jsonl")
	os.WriteFile(tampered, []byte(strings.Replace(readText(t, l), "Test One", "Test 0ne", 1)), 0o644)
	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	os.WriteFile(empty, nil, 0o644)
	badUsers := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(badUsers, []byte(`{"people":[]}`), 0o644)

	cases := []struct {
		name string
		args []string
		code int
	}{
		{"clean verify", []string{"verify", l}, 0},
		{"tampered verify", []string{"verify", tampered}, 1},
		{"empty file is a clean ledger", []string{"verify", empty}, 0},
		{"missing file", []string{"verify", filepath.Join(t.TempDir(), "nope.jsonl")}, 2},
		{"unknown command", []string{"frobnicate"}, 2},
		{"no command", nil, 2},
		{"verify without file", []string{"verify"}, 2},
		{"bad format", []string{"verify", l, "--format", "xml"}, 2},
		{"wrong option", []string{"verify", l, "--bogus", "1"}, 2},
		{"option without value", []string{"verify", l, "--users"}, 2},
		{"bad users file", []string{"verify", l, "--users", badUsers}, 2},
		{"bad --at", []string{"add", l, "--actor", "u.t1", "--action", "create", "--record", "X", "--at", "yesterday"}, 2},
		{"bad --seq", []string{"sign", l, "--users", u, "--user", "u.t1", "--seq", "one", "--meaning", "review"}, 2},
		{"export bad format", []string{"export", l, "--format", "xml"}, 2},
		{"user without add", []string{"user", "list", u}, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if code, out, errOut := cli("", "", c.args...); code != c.code {
				t.Fatalf("exit %d, want %d\n%s%s", code, c.code, out, errOut)
			}
		})
	}
}

func TestEmptyLedgerReport(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "e.jsonl")
	mustOK(t, "init", empty)
	want := "OK: 0 entries, 0 signatures, 0 errors, 0 warnings, head 0:" + ledger.Zero + "\n"
	if got := mustOK(t, "verify", empty); got != want {
		t.Fatal(got)
	}
}

func TestDemoDefaultFolder(t *testing.T) {
	d := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(d); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	code, out, _ := cli("", "", "demo")
	if code != 0 || !strings.Contains(out, "demo: every file gave exactly its expected rule IDs") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(d, "demo-out", "truncated.jsonl")); err != nil {
		t.Fatal(err)
	}
}
