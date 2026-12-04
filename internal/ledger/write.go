package ledger

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// PasswordRounds is the number of SHA-256 rounds of the password hash.
const PasswordRounds = 100_000

// PasswordHash hashes salt || password, then hashes each digest again, PasswordRounds in total.
func PasswordHash(salt []byte, password string) [32]byte {
	d := sha256.Sum256(append(append([]byte{}, salt...), password...))
	for i := 1; i < PasswordRounds; i++ {
		d = sha256.Sum256(d[:])
	}
	return d
}

// ReadLedger reads a file as text; invalid UTF-8 bytes become U+FFFD.
func ReadLedger(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot read %s: %v", path, err)
	}
	return strings.ToValidUTF8(string(b), "�"), nil
}

// LoadUsers reads a users file: {"users":[{"id","name","salt","pw"}...]}.
func LoadUsers(path string) ([]User, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", path, err)
	}
	bad := func(m string) error { return fmt.Errorf("%s: not a valid users file (%s)", path, m) }
	root, err := ParseJSON(string(b))
	if err != nil {
		return nil, bad(err.Error())
	}
	if root.Kind != KindObj {
		return nil, bad("not an object")
	}
	list, ok := root.Get("users")
	if !ok || list.Kind != KindArr {
		return nil, bad(`no "users" array`)
	}
	users := []User{}
	for _, u := range list.Items {
		if u.Kind != KindObj {
			return nil, bad("a user is not an object")
		}
		var vals [4]string
		for i, k := range []string{"id", "name", "salt", "pw"} {
			if vals[i], err = u.GetStr(k); err != nil {
				return nil, bad(err.Error())
			}
		}
		users = append(users, User{vals[0], vals[1], vals[2], vals[3]})
	}
	return users, nil
}

// AddUser appends a user with a new random salt. It refuses a reused ID.
func AddUser(path, id, name, password string) error {
	users := []User{}
	if _, err := os.Stat(path); err == nil {
		if users, err = LoadUsers(path); err != nil {
			return err
		}
	}
	if strings.TrimSpace(id) == "" || strings.TrimSpace(name) == "" {
		return errors.New("--id and --name must not be empty")
	}
	for _, u := range users {
		if u.ID == id {
			return fmt.Errorf("refused: user ID %s already exists (one ID, one person)", id)
		}
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("cannot make a salt: %v", err)
	}
	pw := PasswordHash(salt, password)
	users = append(users, User{id, name, hex.EncodeToString(salt), hex.EncodeToString(pw[:])})
	items := make([]string, len(users))
	for i, u := range users {
		items[i] = fmt.Sprintf(`{"id":%s,"name":%s,"salt":%s,"pw":%s}`, Quote(u.ID), Quote(u.Name), Quote(u.Salt), Quote(u.Pw))
	}
	text := `{"users":[` + strings.Join(items, ",") + "]}\n"
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return fmt.Errorf("cannot write %s: %v", path, err)
	}
	return nil
}

// AppendChecked verifies the file, then verifies it again with the new entry,
// and appends the entry only when both are clean. It returns the sealed entry.
func AppendChecked(path string, key []byte, users []User, e Entry) (Entry, error) {
	text, err := ReadLedger(path)
	if err != nil {
		return e, err
	}
	rep := Verify(text, key, users, nil)
	if rep.Errors() > 0 {
		return e, fmt.Errorf("refused: %s has errors; run verify (%s)", path, firstErrors(rep))
	}
	prev := Zero
	e.Seq = 1
	if n := len(rep.Entries); n > 0 {
		last := rep.Entries[n-1]
		if key == nil && anyMac(rep.Entries) {
			return e, errors.New("refused: LED006 the ledger is sealed with a key; set LEDGER_KEY")
		}
		e.Seq, prev = last.Seq+1, last.Hash
	}
	e.Seal(prev, key)
	line := e.Line() + "\n"
	if after := Verify(text+line, key, users, nil); after.Errors() > 0 {
		return e, fmt.Errorf("refused: %s", firstErrors(after))
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return e, fmt.Errorf("cannot open %s: %v", path, err)
	}
	defer file.Close()
	if _, err := file.WriteString(line); err != nil {
		return e, fmt.Errorf("cannot write %s: %v", path, err)
	}
	return e, nil
}

func anyMac(entries []Entry) bool {
	for _, x := range entries {
		if x.HasMac {
			return true
		}
	}
	return false
}

// firstErrors lists up to 3 errors as "RULE seq N: message".
func firstErrors(rep Report) string {
	var list []string
	for _, f := range rep.Findings {
		if f.Error && len(list) < 3 {
			list = append(list, fmt.Sprintf("%s seq %d: %s", f.Rule, f.Seq, f.Msg))
		}
	}
	return strings.Join(list, "; ")
}

// Sign checks the identity and the password, then appends a signature that
// links to entry e.SignsSeq by its hash.
func Sign(path string, users []User, password string, e Entry, key []byte) (Entry, error) {
	var u *User
	for i := range users {
		if users[i].ID == e.Signer {
			u = &users[i]
			break
		}
	}
	if u == nil {
		return e, fmt.Errorf("refused: unknown user %s", e.Signer)
	}
	salt, err := hex.DecodeString(u.Salt)
	if err != nil {
		salt = nil
	}
	got := PasswordHash(salt, password)
	if !ConstantTimeEqual(hex.EncodeToString(got[:]), u.Pw) {
		return e, errors.New("refused: wrong password")
	}
	text, err := ReadLedger(path)
	if err != nil {
		return e, err
	}
	entries := Verify(text, nil, nil, nil).Entries
	for _, x := range entries {
		if x.Kind == "signature" && x.Signer == e.Signer && x.SignsSeq == e.SignsSeq {
			return e, fmt.Errorf("refused: %s already signed seq %d", e.Signer, e.SignsSeq)
		}
	}
	e.Name = u.Name
	for _, x := range entries {
		if x.Seq == e.SignsSeq {
			e.SignsHash = x.Hash
			break
		}
	}
	return AppendChecked(path, key, users, e)
}
