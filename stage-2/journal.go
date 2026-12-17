package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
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
// one a completed request of §12 with its response. A record is written before
// its response is sent, so what a caller has been told is always in the file.
//
// Writes are not synced to the disk one by one: the kernel holds them, so they
// outlive the process however it ends, but not a crash of the host.

// record is one line of the journal: a reset, or a completed request.
type record struct {
	Reset    json.RawMessage `json:"reset,omitempty"`
	Caller   string          `json:"caller,omitempty"`
	Key      []byte          `json:"key,omitempty"`
	Path     string          `json:"path,omitempty"`
	Body     json.RawMessage `json:"body,omitempty"`
	Status   int             `json:"status,omitempty"`
	Response json.RawMessage `json:"response,omitempty"`
}

func (r *record) line() ([]byte, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "%08x %s\n", crc32.ChecksumIEEE(body), body), nil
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

// history is the journal's content, kept compressed for the export.
type history struct {
	packed [][]byte // gzip members, never modified
	tail   []byte   // lines not yet packed
}

const packSize = 1 << 20

func (h *history) add(line []byte) {
	h.tail = append(h.tail, line...)
	if len(h.tail) >= packSize {
		h.packed = append(h.packed, pack(h.tail))
		h.tail = h.tail[:0]
	}
}

func pack(lines []byte) []byte {
	var out bytes.Buffer
	w, _ := gzip.NewWriterLevel(&out, gzip.BestSpeed) // the level is valid
	w.Write(lines)                                    // a bytes.Buffer takes every write
	w.Close()
	return out.Bytes()
}

// replay builds the state a sequence of lines describes. A line that cannot be
// read stops it: replay returns what came before and the offset of that line.
func replay(lines io.Reader) (*state, history, int64, error) {
	s, h, offset := newState(nil), history{}, int64(0)
	r := bufio.NewReaderSize(lines, 1<<16)
	for first := true; ; first = false {
		line, err := r.ReadBytes('\n')
		if err == io.EOF && len(line) == 0 {
			return s, h, offset, nil
		}
		if err != nil && err != io.EOF {
			return s, h, offset, err
		}
		rec, err := parseLine(line)
		if err != nil {
			return s, h, offset, err
		}
		if (rec.Reset != nil) != first {
			return s, h, offset, errors.New("the reset must be the first record and the only one")
		}
		if first {
			reset, err := parseReset(rec.Reset)
			if err != nil {
				return s, h, offset, err
			}
			s = newState(reset)
		} else {
			e, ok := findEndpoint(rec.Path)
			if !ok || e.known != nil && !e.known(s) {
				return s, h, offset, fmt.Errorf("a record has the unknown path %s", rec.Path)
			}
			req, err := e.parseRequest(rec.Body)
			if err != nil {
				return s, h, offset, err
			}
			s.apply(rec, req)
		}
		h.add(line)
		offset += int64(len(line))
	}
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

// prepareJournal writes lines to a new file that install can put in the place
// of the current journal.
func prepareJournal(dir string, lines io.Reader, h history) (*journal, error) {
	f, err := os.CreateTemp(dir, "replacement-*")
	if err != nil {
		return nil, err
	}
	size, err := io.Copy(f, lines)
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return &journal{path: f.Name(), file: f, size: size, history: h}, nil
}

// replaceWith puts a prepared journal in the place of this one, all or nothing.
func (j *journal) replaceWith(next *journal) error {
	if err := os.Rename(next.path, j.path); err != nil {
		next.file.Close()
		os.Remove(next.path)
		return err
	}
	j.file.Close()
	next.path = j.path
	*j = *next
	return nil
}
