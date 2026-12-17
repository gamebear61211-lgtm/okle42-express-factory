package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
)

// The journal is the service's only durable state: a file of records, one to a
// line, each behind a checksum. The first record is a reset and every later
// one a completed request of §12 with its response, or a mark that the records
// before it are from an earlier stage. A record is written before
// its response is sent, so what a caller has been told is always in the file.
//
// Writes are not synced to the disk one by one: the kernel holds them, so they
// outlive the process however it ends, but not a crash of the host.

// record is one line of the journal: a reset, a completed request or a mark.
type record struct {
	Reset    json.RawMessage `json:"reset,omitempty"`
	Earlier  bool            `json:"earlier_stage,omitempty"` // a mark: the records before it are from stage 1 or 2
	Stage3   bool            `json:"stage_3,omitempty"`       // a mark: they are from stage 1, 2 or 3
	Caller   string          `json:"caller,omitempty"`
	Key      []byte          `json:"key,omitempty"`
	Path     string          `json:"path,omitempty"`
	Body     json.RawMessage `json:"body,omitempty"`
	Status   int             `json:"status,omitempty"`
	Response json.RawMessage `json:"response,omitempty"`
}

func (r *record) isMark() bool { return r.Earlier || r.Stage3 }

// mark applies a mark.
func (s *state) mark(r *record) {
	if r.Earlier {
		s.cameFromBeforeHistory()
	}
	if r.Stage3 {
		s.cameFromBeforeRevisions()
	}
}

func (r *record) line() ([]byte, error) {
	// A response can be large, and is JSON from json.Marshal already: it goes in
	// as it is, where json.Marshal would read all of it again.
	rest := *r
	rest.Response = nil
	body, err := json.Marshal(rest)
	if err != nil {
		return nil, err
	}
	line := make([]byte, 9, 9+len(body)+len(r.Response)+16)
	line = append(line, body...)
	if len(r.Response) > 0 {
		line = append(line[:len(line)-1], `,"response":`...)
		line = append(append(line, r.Response...), '}')
	}
	copy(line, fmt.Sprintf("%08x ", crc32.ChecksumIEEE(line[9:])))
	return append(line, '\n'), nil
}

var errDamaged = errors.New("damaged record")

func parseLine(line []byte) (*record, error) {
	if len(line) < 10 || line[8] != ' ' || line[len(line)-1] != '\n' {
		return nil, errDamaged
	}
	body := line[9 : len(line)-1]
	if fmt.Sprintf("%08x", crc32.ChecksumIEEE(body)) != string(line[:8]) {
		return nil, errDamaged
	}
	rec := &record{}
	if err := json.Unmarshal(body, rec); err != nil {
		return nil, errDamaged
	}
	return rec, nil
}

// history is the journal's content, kept ready for the export.
type history struct {
	packed []chunk // never modified
	tail   []byte  // lines not yet packed
}

const packSize = 1 << 20

func (h *history) add(line []byte) {
	h.tail = append(h.tail, line...)
	if len(h.tail) >= packSize {
		h.packed = append(h.packed, pack(h.tail))
		h.tail = h.tail[:0]
	}
}

// decoded is a line of the journal, read as far as that takes no state. One of
// reset, rec is a mark and req says what it is, or err why it cannot be read.
type decoded struct {
	line     []byte
	rec      *record
	reset    *resetRequest
	endpoint endpoint
	req      request
	err      error
}

func decode(line []byte) decoded {
	d := decoded{line: line}
	if d.rec, d.err = parseLine(line); d.err != nil || d.rec.isMark() {
		return d
	}
	if d.rec.Reset != nil {
		d.reset, d.err = parseReset(d.rec.Reset)
		return d
	}
	var ok bool
	if d.endpoint, ok = findEndpoint(d.rec.Path); !ok {
		d.err = fmt.Errorf("a record has the unknown path %s", d.rec.Path)
		return d
	}
	if d.req, d.err = d.endpoint.parseRequest(d.rec.Body); d.err != nil {
		return d
	}
	if p, ok := d.req.(*planRequest); ok && d.rec.Status < 300 {
		d.err = p.recall(d.rec.Response)
	}
	return d
}

// decodeLines decodes lines in their order, up to the first with an error, ahead
// of the one who takes them: a long journal is read on two processors. The
// channel closes when no more is read.
func decodeLines(lines io.Reader) <-chan decoded {
	out := make(chan decoded, 64)
	go func() {
		defer close(out)
		r := bufio.NewReaderSize(lines, 1<<16)
		for {
			line, err := r.ReadBytes('\n')
			if err == io.EOF && len(line) == 0 {
				return
			}
			if err != nil && err != io.EOF {
				out <- decoded{err: err}
				return
			}
			d := decode(line)
			out <- d
			if d.err != nil {
				return
			}
		}
	}()
	return out
}

// replay builds the state a sequence of lines describes. A line that cannot be
// read stops it: replay returns what came before and the offset of that line.
func replay(lines io.Reader) (*state, history, int64, error) {
	s, h, offset := newState(nil), history{}, int64(0)
	ahead := decodeLines(lines)
	defer func() {
		for range ahead { // nothing reads lines any more once this returns
		}
	}()
	first := true
	for d := range ahead {
		if d.err != nil {
			return s, h, offset, d.err
		}
		if (d.reset != nil) != first {
			return s, h, offset, errors.New("the reset must be the first record and the only one")
		}
		first = false
		switch {
		case d.reset != nil:
			s = newState(d.reset)
		case d.rec.isMark():
			s.mark(d.rec)
		case d.endpoint.known != nil && !d.endpoint.known(s):
			return s, h, offset, fmt.Errorf("a record has the unknown path %s", d.rec.Path)
		default:
			if one, ok := d.req.(resolver); ok {
				if err := one.resolve(s); err != nil {
					return s, h, offset, err
				}
			}
			s.apply(d.rec, d.req)
		}
		h.add(d.line)
		offset += int64(len(d.line))
	}
	return s, h, offset, nil
}

// journal is the open file.
type journal struct {
	path   string
	file   *os.File
	size   int64
	broken error
	history
}

// openJournal opens or creates the journal in a directory and replays it. A
// last record that was cut short was never answered, and is dropped. Damage
// anywhere else is an error.
func openJournal(dir string) (*journal, *state, error) {
	leftovers, _ := filepath.Glob(filepath.Join(dir, "replacement-*")) // the pattern is valid
	for _, name := range leftovers {
		os.Remove(name)
	}
	j := &journal{path: filepath.Join(dir, "journal")}
	var err error
	if j.file, err = os.OpenFile(j.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600); err != nil {
		return nil, nil, err
	}
	s, h, offset, err := replay(j.file)
	if errors.Is(err, errDamaged) {
		if err = j.onlyDamageFrom(offset); err == nil {
			err = j.file.Truncate(offset)
		}
	}
	if err != nil {
		j.file.Close()
		return nil, nil, fmt.Errorf("%s at byte %d: %w", j.path, offset, err)
	}
	j.history, j.size = h, offset
	return j, s, nil
}

// onlyDamageFrom checks that no whole record follows the damaged one at offset.
func (j *journal) onlyDamageFrom(offset int64) error {
	if _, err := j.file.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReader(j.file)
	for {
		line, err := r.ReadBytes('\n')
		if _, bad := parseLine(line); bad == nil {
			return errDamaged
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// append writes one record. When it fails the file is as it was.
func (j *journal) append(rec *record) error {
	if j.broken != nil {
		return j.broken
	}
	line, err := rec.line()
	if err != nil {
		return err
	}
	if _, err := j.file.Write(line); err != nil {
		undo := j.file.Truncate(j.size)
		if undo == nil {
			_, undo = j.file.Seek(j.size, io.SeekStart)
		}
		j.broken = undo // the file may end in half a record: nothing may follow it
		return err
	}
	j.size += int64(len(line))
	j.add(line)
	return nil
}

// newJournal makes an empty journal beside the current one, for replaceWith.
func newJournal(dir string) (*journal, error) {
	f, err := os.CreateTemp(dir, "replacement-*")
	if err != nil {
		return nil, err
	}
	return &journal{path: f.Name(), file: f}, nil
}

// discard removes a new journal that will not be used.
func (j *journal) discard() {
	j.file.Close()
	os.Remove(j.path)
}

// fill copies lines into a new journal and returns the state they describe.
func (j *journal) fill(lines io.Reader) (*state, error) {
	s, h, size, err := replay(io.TeeReader(lines, j.file))
	j.history, j.size = h, size
	return s, err
}

// replaceWith puts a prepared journal in the place of this one, all or nothing.
func (j *journal) replaceWith(next *journal) error {
	if err := os.Rename(next.path, j.path); err != nil {
		next.discard()
		return err
	}
	j.file.Close()
	next.path = j.path
	*j = *next
	return nil
}
