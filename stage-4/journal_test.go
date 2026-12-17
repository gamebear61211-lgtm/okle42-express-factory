package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// busy makes a state with something of every kind in it.
func busy(t *testing.T) *service {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0", "1.2.0")
	s.scan("d1", 0, libz("1.0.0"))
	s.scan("d3", 1, libz("1.1.0"))
	s.advise("A", 95, 1, z12)
	s.advise("B", 45, 2, `[{"introduced":null,"fixed":"1.1.0"}]`)
	s.want(s.post("/advisories/B/exploited", "F", `{"day":3}`), 200, "")
	s.want(s.post("/deployments/d3/changes", "O", `{"day":3,"windows":[6,2,3]}`), 200, "")
	s.want(s.post("/tokens", "O", `{"team_id":"t2","token":"N2","day":3}`), 200, "")
	s.want(s.do("POST", "/plans", "O", "plan", `{"day":3,"slots":5}`), 201, "")
	s.releaseIn(heron, "libh", 4, "1.0", "1.1", "1.2", "1.3")
	s.adviseIn(heron, "libh", "H", 60, 4, below("1.1"))
	s.scan("d2", 4, `[`+runs(heron, "libh", "1.0.0")+`]`)
	s.scan("d3", 4, `[`+runs(heron, "libh", "1.0")+`,`+runs(plain, "libz", "1.1.0")+`]`)
	s.want(s.post("/yanks", "F", `{`+in(heron, "libh")+`,"version":"1.1.0","day":4}`), 200, "")
	s.want(s.post("/freezes", "T1", `{"deployment_id":"d1","from":10,"until":10,"day":5}`), 201, "")
	s.want(s.amend("H", 6, `"ranges":[{"introduced":"1.0","fixed":"1.3"}],"severity":80`), 200, "")
	s.want(s.accept("N2", "d2", "H", 30, 7), 201, "")
	s.scan("d1", 3, libz("1.1.0"))
	s.want(s.post("/advisories/A/exploited", "F", `{"day":8,"since":2}`), 200, "")
	s.want(s.post("/advisories/B/withdrawal", "F", `{"day":8}`), 200, "")
	s.want(s.do("POST", "/releases", "F", "kept\xff", `{"package":"a","version":"1.0.0","day":9}`), 201, "")
	return s
}

// view is everything the service can be asked, and what it would do next.
func view(s *service) string {
	var out []string
	for _, target := range []string{"/summary", "/exposures", "/deployments/d1", "/deployments/d2", "/deployments/d3", "/advisories/A", "/advisories/B", "/advisories/H", "/exposures?as_of=4&known=6", "/summary?as_of=8"} {
		out = append(out, s.get(target, "O").raw)
	}
	for _, c := range [][4]string{
		{"/plans", "O", "plan", `{"day":3,"slots":5}`},
		{"/releases", "F", "kept\xff", `{"package":"a","version":"1.0.0","day":9}`},
		{"/releases", "F", "kept\xfe", `{"package":"a","version":"1.0.0","day":8}`},
		{"/plans", "O", "next", `{"day":10,"slots":5}`},
	} {
		out = append(out, fmt.Sprint(s.do("POST", c[0], c[1], c[2], c[3])))
	}
	out = append(out, fmt.Sprint(s.get("/exposures", "T2"), s.get("/exposures", "N2")))
	return strings.Join(out, "\n")
}

func TestRestartKeepsEverything(t *testing.T) {
	a, b := busy(t), busy(t)
	b.restart()
	if got, want := view(b), view(a); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestTornLastRecordIsDropped(t *testing.T) {
	s := busy(t)
	path := filepath.Join(s.dir, "journal")
	whole, _ := os.ReadFile(path)
	before := strings.LastIndex(string(whole[:len(whole)-1]), "\n") + 1
	for _, cut := range []int{before + 1, before + 9, before + 40, len(whole) - 1} {
		os.WriteFile(path, whole[:cut], 0o600)
		s.restart()
		s.want(s.get("/summary", "O"), 200, "")
		if kept, _ := os.ReadFile(path); len(kept) != before {
			t.Errorf("cut at %d: %d bytes kept, want %d", cut, len(kept), before)
		}
		s.want(s.do("POST", "/releases", "F", "kept\xff", `{"package":"a","version":"1.0.0","day":9}`), 201, "")
		s.restart()
		s.want(s.do("POST", "/releases", "F", "again", `{"package":"a","version":"1.0.0","day":9}`), 409, "already_released")
	}
}

func TestDamageInTheMiddleIsNotHidden(t *testing.T) {
	s := busy(t)
	path := filepath.Join(s.dir, "journal")
	whole, _ := os.ReadFile(path)
	whole[len(whole)/2] ^= 1
	os.WriteFile(path, whole, 0o600)
	if _, err := newServer(s.dir); err == nil {
		t.Error("the service started without part of its history")
	}
	if kept, _ := os.ReadFile(path); string(kept) != string(whole) {
		t.Error("the damaged journal was changed")
	}
}

func TestExportImport(t *testing.T) {
	a := busy(t)
	document := a.get("/_test/export", "").raw
	var v any
	json.Unmarshal([]byte(document), &v)
	pretty, _ := json.MarshalIndent(v, " ", "  ")
	b := start(t)
	b.want(b.do("POST", "/_test/import", "", "", string(pretty)), 204, "")
	b.restart()
	if got, want := view(b), view(a); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestExportSpansPackedHistory(t *testing.T) {
	a := start(t)
	a.release("libz", 0, "1.0.0")
	for i := 0; a.v.journal.size < 5*packSize/2; i++ {
		a.want(a.do("POST", "/deployments/d1/scans", "S", fmt.Sprintf("%0200d", i), `{"day":0,"packages":[]}`), 200, "")
	}
	if len(a.v.journal.packed) < 2 {
		t.Fatal("nothing was packed")
	}
	b := start(t)
	b.want(b.do("POST", "/_test/import", "", "", a.get("/_test/export", "").raw), 204, "")
	one, _ := os.ReadFile(filepath.Join(a.dir, "journal"))
	two, _ := os.ReadFile(filepath.Join(b.dir, "journal"))
	if string(one) != string(two) {
		t.Error("the imported journal differs")
	}
}

func TestForeignImportChangesNothing(t *testing.T) {
	s := busy(t)
	var document map[string]any
	json.Unmarshal([]byte(s.get("/_test/export", "").raw), &document)
	altered := func(name string, value any) string {
		c := map[string]any{}
		for k, v := range document {
			c[k] = v
		}
		c[name] = value
		out, _ := json.Marshal(c)
		return string(out)
	}
	chunks := document["data"].([]any)
	data := chunks[0].(string)
	with := func(chunks ...any) string { return altered("data", chunks) }
	for _, body := range []string{``, `null`, `{}`, `[]`, fleet, altered("format", "x"), altered("extra", 1), altered("data", nil),
		altered("data", data), with(), with(1), with(data, data), with(data, ""), with(data[:len(data)-4]), with(data[:8] + "\n" + data[8:]), altered("sha256", strings.Repeat("0", 64))} {
		s.want(s.do("POST", "/_test/import", "", "", body), 422, "validation_failed")
	}
	if got, want := view(s), view(busy(t)); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestFailedWriteChangesNothing(t *testing.T) {
	s := busy(t)
	before := s.get("/summary", "O")
	s.v.journal.file.Close()
	const body = `{"package":"q","version":"1.0.0","day":50}`
	if got := s.do("POST", "/releases", "F", "lost", body); got.status != 500 {
		t.Errorf("%+v", got)
	}
	if after := s.get("/summary", "O"); after != before {
		t.Errorf("%s became %s", before.raw, after.raw)
	}
	s.restart()
	s.want(s.do("POST", "/releases", "F", "lost", body), 201, "")
}

// A line is a record as json.Marshal writes it, behind its checksum.
func TestRecordLine(t *testing.T) {
	response, err := json.Marshal(map[string]string{"a": "<&>\u2028 é", "b": "\\\""})
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range []*record{
		{Reset: json.RawMessage(`{"teams":[]}`)},
		{Caller: "ops", Key: []byte("k\xff"), Path: "/plans", Body: json.RawMessage(`{"day":1}`), Status: 201, Response: response},
	} {
		line, err := rec.line()
		if err != nil {
			t.Fatal(err)
		}
		if want, _ := json.Marshal(rec); string(line[9:len(line)-1]) != string(want) {
			t.Errorf("got  %s\nwant %s", line[9:], want)
		}
		if got, err := parseLine(line); err != nil || !reflect.DeepEqual(got, rec) {
			t.Errorf("read back as %+v, %v", got, err)
		}
	}
}
