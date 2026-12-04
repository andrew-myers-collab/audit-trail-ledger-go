// Command ledger keeps an append-only, hash-chained audit trail with
// signature entries, and verifies it against rules LED001-LED012.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"example.com/audit-trail-ledger-go/internal/ledger"
)

const usage = `usage:
  ledger init FILE
  ledger user add USERS --id ID --name "Printed Name" --password-stdin
  ledger add FILE --actor ID --action create|modify|delete --record RID [--field k=v]... [--reason TEXT] [--at TS]
  ledger sign FILE --users USERS --user ID --seq N --meaning review|approval|responsibility|authorship --password-stdin [--at TS]
  ledger verify FILE [--users USERS] [--anchor N:HEX] [--format text|json]
  ledger head FILE
  ledger show FILE --record RID
  ledger export FILE --format csv
  ledger demo [DIR]`

func main() {
	os.Exit(run(os.Args[1:], os.Getenv("LEDGER_KEY"), os.Stdin, os.Stdout, os.Stderr))
}

// run executes one command and returns the exit code:
// 0 = OK, 1 = verify found an error, 2 = usage, I/O, or refused write.
func run(args []string, keyText string, stdin io.Reader, stdout, stderr io.Writer) int {
	code, err := dispatch(args, keyText, stdin, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "ledger: %v\n", err)
		return 2
	}
	return code
}

type option struct{ name, value string }

// cmdArgs holds positional words, "--name value" options in order, and the one flag.
type cmdArgs struct {
	pos           []string
	opts          []option
	passwordStdin bool
}

func parseArgs(raw []string) (cmdArgs, error) {
	var a cmdArgs
	for i := 0; i < len(raw); i++ {
		switch name, isOpt := strings.CutPrefix(raw[i], "--"); {
		case raw[i] == "--password-stdin":
			a.passwordStdin = true
		case isOpt:
			if i+1 >= len(raw) {
				return a, fmt.Errorf("--%s needs a value", name)
			}
			a.opts = append(a.opts, option{name, raw[i+1]})
			i++
		default:
			a.pos = append(a.pos, raw[i])
		}
	}
	return a, nil
}

// get returns the last value of an option.
func (a cmdArgs) get(name string) (string, bool) {
	for i := len(a.opts) - 1; i >= 0; i-- {
		if a.opts[i].name == name {
			return a.opts[i].value, true
		}
	}
	return "", false
}

func (a cmdArgs) req(name string) (string, error) {
	if v, ok := a.get(name); ok {
		return v, nil
	}
	return "", fmt.Errorf("missing --%s\n%s", name, usage)
}

// allow checks that every option belongs to the command and the positional count is in range.
func (a cmdArgs) allow(minPos, maxPos int, names ...string) error {
	for _, o := range a.opts {
		if !slices.Contains(names, o.name) {
			return fmt.Errorf("unknown option --%s\n%s", o.name, usage)
		}
	}
	if len(a.pos) < minPos || len(a.pos) > maxPos {
		return errors.New(usage)
	}
	return nil
}

// reqs reads required options in order and stops at the first one that is missing.
func (a cmdArgs) reqs(names ...string) ([]string, error) {
	out := make([]string, len(names))
	for i, n := range names {
		v, err := a.req(n)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func dispatch(raw []string, keyText string, stdin io.Reader, stdout io.Writer) (int, error) {
	a, err := parseArgs(raw)
	if err != nil {
		return 2, err
	}
	var key []byte
	if keyText != "" {
		key = []byte(keyText)
	}
	cmd := ""
	if len(a.pos) > 0 {
		cmd = a.pos[0]
	}
	if cmd == "user" && (len(a.pos) < 2 || a.pos[1] != "add") {
		cmd = ""
	}

	switch cmd {
	case "init":
		if err := a.allow(2, 2); err != nil {
			return 2, err
		}
		f, err := os.OpenFile(a.pos[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return 2, fmt.Errorf("cannot create %s: %v", a.pos[1], err)
		}
		f.Close()
		fmt.Fprintf(stdout, "created %s\n", a.pos[1])
		return 0, nil

	case "user":
		if err := a.allow(3, 3, "id", "name"); err != nil {
			return 2, err
		}
		pw, err := readPassword(a, stdin)
		if err != nil {
			return 2, err
		}
		v, err := a.reqs("id", "name")
		if err != nil {
			return 2, err
		}
		if err := ledger.AddUser(a.pos[2], v[0], v[1], pw); err != nil {
			return 2, err
		}
		fmt.Fprintf(stdout, "added user %s\n", v[0])
		return 0, nil

	case "add":
		if err := a.allow(2, 2, "actor", "action", "record", "field", "reason", "at"); err != nil {
			return 2, err
		}
		action, err := a.req("action")
		if err != nil {
			return 2, err
		}
		if !slices.Contains(ledger.Actions, action) {
			return 2, fmt.Errorf("--action must be create, modify, or delete\n%s", usage)
		}
		var fields []ledger.Field
		for _, o := range a.opts {
			if o.name != "field" {
				continue
			}
			k, v, found := strings.Cut(o.value, "=")
			if !found || k == "" {
				return 2, fmt.Errorf("--field must be k=v, got %s", o.value)
			}
			fields = append(fields, ledger.Field{Key: k, Val: v})
		}
		ts, err := tsArg(a)
		if err != nil {
			return 2, err
		}
		v, err := a.reqs("record", "actor")
		if err != nil {
			return 2, err
		}
		reason, _ := a.get("reason")
		e := ledger.NewChange(ts, v[0], action, v[1], reason, fields)
		for i := 1; i < len(e.Fields); i++ {
			if e.Fields[i].Key == e.Fields[i-1].Key {
				return 2, errors.New("a --field key is given twice")
			}
		}
		if e, err = ledger.AppendChecked(a.pos[1], key, nil, e); err != nil {
			return 2, err
		}
		fmt.Fprintf(stdout, "appended seq %d hash %s\n", e.Seq, e.Hash)
		return 0, nil

	case "sign":
		if err := a.allow(2, 2, "users", "user", "seq", "meaning", "at"); err != nil {
			return 2, err
		}
		seqText, err := a.req("seq")
		if err != nil {
			return 2, err
		}
		seq, err := parseWhole(seqText)
		if err != nil {
			return 2, errors.New("--seq must be a whole number")
		}
		usersPath, err := a.req("users")
		if err != nil {
			return 2, err
		}
		users, err := ledger.LoadUsers(usersPath)
		if err != nil {
			return 2, err
		}
		pw, err := readPassword(a, stdin)
		if err != nil {
			return 2, err
		}
		ts, err := tsArg(a)
		if err != nil {
			return 2, err
		}
		v, err := a.reqs("user", "meaning")
		if err != nil {
			return 2, err
		}
		e, err := ledger.Sign(a.pos[1], users, pw, ledger.NewSignature(ts, seq, v[0], v[1]), key)
		if err != nil {
			return 2, err
		}
		fmt.Fprintf(stdout, "appended seq %d hash %s\n", e.Seq, e.Hash)
		return 0, nil

	case "verify":
		if err := a.allow(2, 2, "users", "anchor", "format"); err != nil {
			return 2, err
		}
		var users []ledger.User
		if p, ok := a.get("users"); ok {
			if users, err = ledger.LoadUsers(p); err != nil {
				return 2, err
			}
		}
		var anchor *ledger.Anchor
		if s, ok := a.get("anchor"); ok {
			if anchor, err = parseAnchor(s); err != nil {
				return 2, err
			}
		}
		format, ok := a.get("format")
		if !ok {
			format = "text"
		}
		if format != "text" && format != "json" {
			return 2, errors.New("--format must be text or json")
		}
		text, err := ledger.ReadLedger(a.pos[1])
		if err != nil {
			return 2, err
		}
		rep := ledger.Verify(text, key, users, anchor)
		if format == "json" {
			fmt.Fprintln(stdout, rep.JSON(a.pos[1]))
		} else {
			fmt.Fprint(stdout, rep.Text())
		}
		if rep.Errors() > 0 {
			return 1, nil
		}
		return 0, nil

	case "head", "show", "export":
		names := map[string][]string{"head": nil, "show": {"record"}, "export": {"format"}}[cmd]
		if err := a.allow(2, 2, names...); err != nil {
			return 2, err
		}
		if f, ok := a.get("format"); ok && f != "csv" {
			return 2, errors.New("--format must be csv")
		}
		text, err := ledger.ReadLedger(a.pos[1])
		if err != nil {
			return 2, err
		}
		rep := ledger.Verify(text, nil, nil, nil)
		switch cmd {
		case "head":
			if slices.ContainsFunc(rep.Findings, func(f ledger.Finding) bool { return f.Rule == "LED001" }) {
				return 2, errors.New("cannot read every line; run verify")
			}
			fmt.Fprintln(stdout, rep.Head())
		case "show":
			record, err := a.req("record")
			if err != nil {
				return 2, err
			}
			fmt.Fprint(stdout, ledger.Show(rep.Entries, record))
		default:
			fmt.Fprint(stdout, ledger.CSV(rep.Entries))
		}
		return 0, nil

	case "demo":
		if err := a.allow(1, 2); err != nil {
			return 2, err
		}
		dir := "demo-out"
		if len(a.pos) == 2 {
			dir = a.pos[1]
		}
		out, ok, err := ledger.RunDemo(dir)
		if err != nil {
			return 2, err
		}
		fmt.Fprint(stdout, out)
		if !ok {
			return 1, nil
		}
		return 0, nil
	}
	return 2, errors.New(usage)
}

// tsArg is --at when given, else the system clock in UTC.
func tsArg(a cmdArgs) (string, error) {
	if s, ok := a.get("at"); ok {
		return ledger.ParseAt(s)
	}
	return ledger.FormatUTC(time.Now().Unix()), nil
}

// readPassword reads the first line of stdin. The password is never printed or stored.
func readPassword(a cmdArgs, stdin io.Reader) (string, error) {
	line := ""
	if a.passwordStdin {
		s, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", fmt.Errorf("cannot read stdin: %v", err)
		}
		line = s
	}
	pw := strings.TrimRight(line, "\r\n")
	if pw == "" {
		return "", errors.New("give --password-stdin and the password on the first line of stdin")
	}
	return pw, nil
}

// parseWhole reads an unsigned decimal number; one leading "+" is allowed.
func parseWhole(s string) (uint64, error) {
	digits := strings.TrimPrefix(s, "+")
	if digits == "" || strings.ContainsAny(digits[:1], "+-") {
		return 0, errors.New("not a whole number")
	}
	return strconv.ParseUint(digits, 10, 64)
}

func parseAnchor(s string) (*ledger.Anchor, error) {
	bad := fmt.Errorf("--anchor must be N:HEX (64 hex digits), got %s", s)
	n, h, found := strings.Cut(s, ":")
	if !found {
		return nil, bad
	}
	seq, err := parseWhole(n)
	if err != nil || len(h) != 64 || strings.Trim(h, "0123456789abcdefABCDEF") != "" {
		return nil, bad
	}
	return &ledger.Anchor{Seq: seq, Hash: strings.ToLower(h)}, nil
}
