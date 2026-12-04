// Package ledger holds the entry format, the hash chain, the verify rules,
// the checked writes, and the scripted demo of the audit trail.
package ledger

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Zero is the prev value of seq 1.
const Zero = "0000000000000000000000000000000000000000000000000000000000000000"

// Actions and Meanings are the allowed words of a change and of a signature.
var (
	Actions  = []string{"create", "modify", "delete"}
	Meanings = []string{"review", "approval", "responsibility", "authorship"}
)

var (
	changeKeys = []string{"seq", "ts", "kind", "record", "action", "actor", "reason", "fields", "prev", "hash"}
	sigKeys    = []string{"seq", "ts", "kind", "signs_seq", "signs_hash", "signer", "name", "meaning", "prev", "hash"}
)

// Field is one key=value pair of a change.
type Field struct{ Key, Val string }

// Entry is one ledger line. One type holds both kinds; fields that do not
// apply to a kind stay empty. Mac is empty when the entry has no seal.
type Entry struct {
	Seq       uint64
	TS        string
	Kind      string
	Record    string
	Action    string
	Actor     string
	Reason    string
	Fields    []Field
	SignsSeq  uint64
	SignsHash string
	Signer    string
	Name      string
	Meaning   string
	Prev      string
	Hash      string
	Mac       string
	HasMac    bool
}

// NewChange makes a change entry with its fields sorted by key, then value.
func NewChange(ts, record, action, actor, reason string, fields []Field) Entry {
	fields = slices.Clone(fields)
	sort.Slice(fields, func(i, j int) bool {
		if fields[i].Key != fields[j].Key {
			return fields[i].Key < fields[j].Key
		}
		return fields[i].Val < fields[j].Val
	})
	return Entry{TS: ts, Kind: "change", Record: record, Action: action, Actor: actor, Reason: reason, Fields: fields}
}

// NewSignature makes a signature entry; the writer fills name and signs_hash.
func NewSignature(ts string, signsSeq uint64, signer, meaning string) Entry {
	return Entry{TS: ts, Kind: "signature", SignsSeq: signsSeq, Signer: signer, Meaning: meaning}
}

// Body is the hashed text: every key before "prev", then a closing brace.
func (e Entry) Body() string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"seq":%d,"ts":%s,"kind":%s`, e.Seq, Quote(e.TS), Quote(e.Kind))
	if e.Kind == "signature" {
		fmt.Fprintf(&b, `,"signs_seq":%d,"signs_hash":%s,"signer":%s,"name":%s,"meaning":%s}`,
			e.SignsSeq, Quote(e.SignsHash), Quote(e.Signer), Quote(e.Name), Quote(e.Meaning))
		return b.String()
	}
	fmt.Fprintf(&b, `,"record":%s,"action":%s,"actor":%s,"reason":%s,"fields":{`,
		Quote(e.Record), Quote(e.Action), Quote(e.Actor), Quote(e.Reason))
	for i, f := range e.Fields {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(Quote(f.Key) + ":" + Quote(f.Val))
	}
	b.WriteString("}}")
	return b.String()
}

// Line is the full canonical line without the newline.
func (e Entry) Line() string {
	body := e.Body()
	s := body[:len(body)-1] + `,"prev":` + Quote(e.Prev) + `,"hash":` + Quote(e.Hash)
	if e.HasMac {
		s += `,"mac":` + Quote(e.Mac)
	}
	return s + "}"
}

// HashOf is SHA-256(prev + "\n" + body) in lower-case hex.
func HashOf(prev, body string) string {
	sum := sha256.Sum256([]byte(prev + "\n" + body))
	return hex.EncodeToString(sum[:])
}

// MacOf is HMAC-SHA256(key, hash) in lower-case hex.
func MacOf(key []byte, hash string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(hash))
	return hex.EncodeToString(m.Sum(nil))
}

// Seal sets prev, hash, and, with a key, mac. Without a key the mac is removed.
func (e *Entry) Seal(prev string, key []byte) {
	e.Prev = prev
	e.Hash = HashOf(prev, e.Body())
	e.Mac, e.HasMac = "", key != nil
	if key != nil {
		e.Mac = MacOf(key, e.Hash)
	}
}

// ParseLine reads one line strictly: exact key set and order, correct value types.
func ParseLine(line string) (Entry, error) {
	obj, err := ParseJSON(line)
	if err != nil {
		return Entry{}, err
	}
	if obj.Kind != KindObj {
		return Entry{}, fmt.Errorf("not a JSON object")
	}
	kind, err := obj.GetStr("kind")
	if err != nil {
		return Entry{}, err
	}
	var want []string
	switch kind {
	case "change":
		want = changeKeys
	case "signature":
		want = sigKeys
	default:
		return Entry{}, fmt.Errorf("unknown kind %s", Quote(kind))
	}
	n := len(obj.Keys)
	withMac := n == len(want)+1 && slices.Equal(obj.Keys[:n-1], want) && obj.Keys[n-1] == "mac"
	if !slices.Equal(obj.Keys, want) && !withMac {
		return Entry{}, fmt.Errorf("keys missing, extra, or out of order")
	}

	// Read each member in order; keep only the first type error.
	var firstErr error
	str := func(k string) string {
		if firstErr != nil {
			return ""
		}
		s, err := obj.GetStr(k)
		firstErr = err
		return s
	}
	num := func(k string) uint64 {
		if firstErr != nil {
			return 0
		}
		n, err := obj.GetNum(k)
		firstErr = err
		return n
	}
	e := Entry{Seq: num("seq"), TS: str("ts"), Kind: kind, Prev: str("prev"), Hash: str("hash"), HasMac: withMac}
	if withMac {
		e.Mac = str("mac")
	}
	if kind == "signature" {
		e.SignsSeq, e.SignsHash, e.Signer = num("signs_seq"), str("signs_hash"), str("signer")
		e.Name, e.Meaning = str("name"), str("meaning")
		if firstErr != nil {
			return Entry{}, firstErr
		}
		return e, nil
	}
	e.Record, e.Action, e.Actor, e.Reason = str("record"), str("action"), str("actor"), str("reason")
	if firstErr != nil {
		return Entry{}, firstErr
	}
	if !slices.Contains(Actions, e.Action) {
		return Entry{}, fmt.Errorf("unknown action %s", Quote(e.Action))
	}
	fields, _ := obj.Get("fields")
	if fields.Kind != KindObj {
		return Entry{}, fmt.Errorf(`"fields" must be an object`)
	}
	for i, k := range fields.Keys {
		v := fields.Vals[i]
		if v.Kind != KindStr {
			return Entry{}, fmt.Errorf("field %s must be a string", Quote(k))
		}
		e.Fields = append(e.Fields, Field{k, v.Str})
	}
	return e, nil
}

const tsLayout = "2006-01-02T15:04:05Z"

// FormatUTC writes epoch seconds as YYYY-MM-DDTHH:MM:SSZ.
func FormatUTC(epochSecs int64) string {
	return time.Unix(epochSecs, 0).UTC().Format(tsLayout)
}

// ParseAt accepts only YYYY-MM-DDTHH:MM:SSZ with a real calendar date and time.
func ParseAt(s string) (string, error) {
	_, err := time.Parse(tsLayout, s)
	if len(s) != 20 || err != nil {
		return "", fmt.Errorf("--at must be YYYY-MM-DDTHH:MM:SSZ with a real date and time, got %s", Quote(s))
	}
	return s, nil
}
