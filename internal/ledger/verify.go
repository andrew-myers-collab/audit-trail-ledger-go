package ledger

import (
	"crypto/subtle"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Finding is one rule result. Error is false for a warning.
type Finding struct {
	Rule  string
	Error bool
	Seq   uint64
	Msg   string
}

// Report is the result of Verify: the readable entries and the findings sorted by seq.
type Report struct {
	Entries  []Entry
	Findings []Finding
}

// Errors counts the findings with error severity.
func (r Report) Errors() int {
	n := 0
	for _, f := range r.Findings {
		if f.Error {
			n++
		}
	}
	return n
}

// Signatures counts the signature entries.
func (r Report) Signatures() int {
	n := 0
	for _, e := range r.Entries {
		if e.Kind == "signature" {
			n++
		}
	}
	return n
}

// Head is "N:HEX" of the last entry, or seq 0 and 64 zeros for an empty ledger.
func (r Report) Head() string {
	if len(r.Entries) == 0 {
		return "0:" + Zero
	}
	last := r.Entries[len(r.Entries)-1]
	return fmt.Sprintf("%d:%s", last.Seq, last.Hash)
}

// User is one row of the users file. Salt and Pw are hex; the password itself is never stored.
type User struct {
	ID, Name, Salt, Pw string
}

// Anchor is an "N:HEX" value stored outside the ledger.
type Anchor struct {
	Seq  uint64
	Hash string
}

// Verify checks a ledger text against rules LED001-LED012.
// key, users, and anchor are optional (nil).
func Verify(text string, key []byte, users []User, anchor *Anchor) Report {
	var f []Finding
	add := func(rule string, isErr bool, seq uint64, msg string) {
		f = append(f, Finding{rule, isErr, seq, msg})
	}

	lines := strings.Split(text, "\n")
	endsOK := text == "" || strings.HasSuffix(text, "\n")
	if endsOK {
		lines = lines[:len(lines)-1]
	}

	// LED001: parse every line; keep the raw text, which the hash covers.
	type parsed struct {
		lineNo int
		line   string
		e      Entry
	}
	var ps []parsed
	for i, line := range lines {
		e, err := ParseLine(line)
		if err != nil {
			add("LED001", true, uint64(i+1), fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		ps = append(ps, parsed{i + 1, line, e})
	}
	if !endsOK {
		add("LED001", true, uint64(len(lines)), "file does not end with a newline")
	}

	bySeq := map[uint64]Entry{}
	for _, p := range ps {
		if _, dup := bySeq[p.e.Seq]; !dup {
			bySeq[p.e.Seq] = p.e
		}
	}
	live := map[string]bool{}
	lastChange := map[string]uint64{}
	signed := map[uint64]bool{}
	macWarned := false

	for idx, p := range ps {
		e := p.e
		// Chain checks need the line just before; skip them after an unreadable line.
		var before *Entry
		if idx > 0 && ps[idx-1].lineNo+1 == p.lineNo {
			before = &ps[idx-1].e
		}
		if p.lineNo == 1 || before != nil {
			wantSeq, wantPrev, beforeTS := uint64(1), Zero, ""
			if before != nil {
				wantSeq, wantPrev, beforeTS = before.Seq+1, before.Hash, before.TS
			}
			if e.Seq != wantSeq {
				add("LED002", true, e.Seq, fmt.Sprintf("seq %d found where seq %d was expected", e.Seq, wantSeq))
			}
			if e.Prev != wantPrev {
				add("LED003", true, e.Seq, "prev does not equal the hash of the line before")
			}
			if e.TS < beforeTS {
				add("LED005", true, e.Seq, fmt.Sprintf("ts %s is earlier than the previous ts %s", e.TS, beforeTS))
			}
		}

		// LED004: body = raw text before ,"prev": plus "}".
		body := ""
		if i := strings.Index(p.line, `,"prev":`); i >= 0 {
			body = p.line[:i] + "}"
		}
		if HashOf(e.Prev, body) != e.Hash {
			add("LED004", true, e.Seq, "hash does not match content")
		}

		switch {
		case key != nil && !e.HasMac:
			add("LED006", true, e.Seq, "mac missing (key required)")
		case key != nil && !ConstantTimeEqual(MacOf(key, e.Hash), e.Mac):
			add("LED006", true, e.Seq, "mac does not match (key required)")
		case key == nil && e.HasMac && !macWarned:
			macWarned = true
			add("LED006", false, e.Seq, "mac present but LEDGER_KEY is not set; seal not checked")
		}

		if e.Kind == "signature" {
			link := ""
			t, found := bySeq[e.SignsSeq]
			switch {
			case !found:
				link = fmt.Sprintf("signs_seq %d points to no entry", e.SignsSeq)
			case t.Kind == "signature":
				link = fmt.Sprintf("signs_seq %d points to a signature", e.SignsSeq)
			case t.Hash != e.SignsHash:
				link = fmt.Sprintf("signs_hash differs from the hash of seq %d", e.SignsSeq)
			case e.SignsSeq >= e.Seq:
				link = fmt.Sprintf("signs_seq %d is not before the signature", e.SignsSeq)
			}
			// Only a correctly linked signature counts for LED012.
			if link != "" {
				add("LED007", true, e.Seq, link)
			} else {
				signed[e.SignsSeq] = true
			}
			if strings.TrimSpace(e.Name) == "" {
				add("LED008", true, e.Seq, "signature has an empty name")
			}
			if strings.TrimSpace(e.TS) == "" {
				add("LED008", true, e.Seq, "signature has an empty ts")
			}
			if !slices.Contains(Meanings, e.Meaning) {
				add("LED008", true, e.Seq, "signature has a meaning other than review|approval|responsibility|authorship")
			}
			if users != nil {
				i := slices.IndexFunc(users, func(u User) bool { return u.ID == e.Signer })
				switch {
				case i < 0:
					add("LED009", true, e.Seq, fmt.Sprintf("signer %s is not in the users file", e.Signer))
				case users[i].Name != e.Name:
					add("LED009", true, e.Seq, fmt.Sprintf("name %s differs from the users file name %s for %s",
						debugQuote(e.Name), debugQuote(users[i].Name), e.Signer))
				}
			}
			continue
		}

		rec := e.Record
		alive, known := live[rec]
		if e.Action == "create" {
			if known {
				add("LED010", true, e.Seq, "create of existing record "+rec)
			}
			live[rec] = true
		} else {
			if strings.TrimSpace(e.Reason) == "" {
				add("LED010", true, e.Seq, fmt.Sprintf("%s of %s without a reason", e.Action, rec))
			}
			if !alive {
				add("LED010", true, e.Seq, fmt.Sprintf("%s of %s, which was never created or is deleted", e.Action, rec))
			}
			if e.Action == "delete" {
				live[rec] = false
			}
		}
		lastChange[rec] = e.Seq
	}

	if anchor != nil {
		t, found := bySeq[anchor.Seq]
		switch {
		case !found:
			add("LED011", true, anchor.Seq, fmt.Sprintf("anchor seq %d is missing", anchor.Seq))
		case t.Hash != anchor.Hash:
			add("LED011", true, anchor.Seq, fmt.Sprintf("hash of seq %d differs from the anchor", anchor.Seq))
		}
	}

	recs := make([]string, 0, len(lastChange))
	for r := range lastChange {
		recs = append(recs, r)
	}
	sort.Strings(recs)
	for _, r := range recs {
		if seq := lastChange[r]; !signed[seq] {
			add("LED012", false, seq, fmt.Sprintf("last change of %s has no signature after it", r))
		}
	}

	sort.SliceStable(f, func(i, j int) bool { return f[i].Seq < f[j].Seq })
	entries := make([]Entry, len(ps))
	for i, p := range ps {
		entries[i] = p.e
	}
	return Report{Entries: entries, Findings: f}
}

// ConstantTimeEqual compares two strings without an early exit.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// debugQuote writes s in double quotes with the escapes of the original's debug format.
func debugQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteRune('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == 0:
			b.WriteString(`\0`)
		case !unicode.IsPrint(r) && r != ' ':
			b.WriteString(`\u{` + strconv.FormatInt(int64(r), 16) + `}`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
