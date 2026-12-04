package ledger

import (
	"fmt"
	"strings"
)

func severity(isErr bool) string {
	if isErr {
		return "error"
	}
	return "warning"
}

// Text is the verify report: one line per finding, then the status line.
func (r Report) Text() string {
	var b strings.Builder
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "%s %s seq %d: %s\n", f.Rule, severity(f.Error), f.Seq, f.Msg)
	}
	status := "OK"
	if r.Errors() > 0 {
		status = "FAILED"
	}
	fmt.Fprintf(&b, "%s: %d entries, %d signatures, %d errors, %d warnings, head %s\n",
		status, len(r.Entries), r.Signatures(), r.Errors(), len(r.Findings)-r.Errors(), r.Head())
	return b.String()
}

// JSON is the verify report as one JSON object with a fixed key order.
func (r Report) JSON(path string) string {
	items := make([]string, len(r.Findings))
	for i, f := range r.Findings {
		items[i] = fmt.Sprintf(`{"rule":"%s","severity":"%s","seq":%d,"message":%s}`, f.Rule, severity(f.Error), f.Seq, Quote(f.Msg))
	}
	return fmt.Sprintf(`{"file":%s,"ok":%t,"entries":%d,"signatures":%d,"errors":%d,"warnings":%d,"head":"%s","findings":[%s]}`,
		Quote(path), r.Errors() == 0, len(r.Entries), r.Signatures(), r.Errors(), len(r.Findings)-r.Errors(), r.Head(), strings.Join(items, ","))
}

func joinFields(fields []Field, sep string) string {
	parts := make([]string, len(fields))
	for i, f := range fields {
		parts[i] = f.Key + "=" + f.Val
	}
	return strings.Join(parts, sep)
}

// Show is the history of one record: its changes and the signatures that link to them.
func Show(entries []Entry, record string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "history of %s:\n", record)
	seqs := map[uint64]bool{}
	for _, e := range entries {
		switch {
		case e.Kind == "change" && e.Record == record:
			seqs[e.Seq] = true
			fmt.Fprintf(&b, "  seq %d %s %s by %s", e.Seq, e.TS, e.Action, e.Actor)
			if len(e.Fields) > 0 {
				b.WriteString(": " + joinFields(e.Fields, " "))
			}
			if e.Reason != "" {
				fmt.Fprintf(&b, " (reason: %s)", e.Reason)
			}
			b.WriteByte('\n')
		case e.Kind == "signature" && seqs[e.SignsSeq]:
			fmt.Fprintf(&b, "  seq %d SIGNED by %s (%s) at %s - meaning: %s\n", e.Seq, e.Name, e.Signer, e.TS, e.Meaning)
		}
	}
	return b.String()
}

// CSV exports every readable entry. A signature row shows the record of the entry it signs.
func CSV(entries []Entry) string {
	var b strings.Builder
	b.WriteString("seq,ts,kind,record,action,actor,reason,fields,signer,meaning,hash\n")
	for _, e := range entries {
		record := e.Record
		if e.Kind == "signature" {
			for _, t := range entries {
				if t.Seq == e.SignsSeq {
					record = t.Record
					break
				}
			}
		}
		cols := []string{fmt.Sprint(e.Seq), e.TS, e.Kind, record, e.Action, e.Actor, e.Reason,
			joinFields(e.Fields, ";"), e.Signer, e.Meaning, e.Hash}
		for i, c := range cols {
			if strings.ContainsAny(c, ",\"\n\r") {
				cols[i] = `"` + strings.ReplaceAll(c, `"`, `""`) + `"`
			}
		}
		b.WriteString(strings.Join(cols, ",") + "\n")
	}
	return b.String()
}
