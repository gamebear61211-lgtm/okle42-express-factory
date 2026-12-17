package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// The export is the journal itself, compressed, in a JSON document of strings
// only: no JSON parser can change them, and the checksum shows any other change.
// It can hold many megabytes, so its chunks are made once, as the journal grows,
// and an export only sends them.

const (
	exportFormat = "exposure-journal-2"
	// stage1Format is what the stage-1 service writes. See parseExport.
	stage1Format = "exposure-journal-1"
)

// chunk is a part of the journal: whole lines, as a gzip member in base64.
type chunk struct {
	data []byte
	sum  [sha256.Size]byte
}

func pack(lines []byte) chunk {
	var out bytes.Buffer
	encoder := base64.NewEncoder(base64.StdEncoding, &out)
	w, _ := gzip.NewWriterLevel(encoder, gzip.BestSpeed) // the level is valid
	w.Write(lines)                                       // a bytes.Buffer takes every write
	w.Close()
	encoder.Close()
	return chunk{out.Bytes(), sha256.Sum256(out.Bytes())}
}

// exportChecksum covers the chunks and their order.
func exportChecksum(sums [][sha256.Size]byte) string {
	all := sha256.New()
	io.WriteString(all, exportFormat+"\n")
	for _, sum := range sums {
		all.Write(sum[:])
	}
	return hex.EncodeToString(all.Sum(nil))
}

// writeExport sends the document of a history:
// {"format": ..., "sha256": ..., "data": [chunk, ...]}.
func writeExport(w http.ResponseWriter, h history) {
	chunks := append(h.packed[:len(h.packed):len(h.packed)], pack(h.tail))
	var sums [][sha256.Size]byte
	length := 0
	for _, c := range chunks {
		sums = append(sums, c.sum)
		length += len(c.data) + len(`"",`)
	}
	head := fmt.Sprintf(`{"format":%q,"sha256":%q,"data":[`, exportFormat, exportChecksum(sums))
	const tail = `]}`
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(head)+length-len(`,`)+len(tail)))
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, head)
	for i, c := range chunks {
		if i > 0 {
			io.WriteString(w, `,`)
		}
		io.WriteString(w, `"`)
		w.Write(c.data) // base64 needs no escaping
		io.WriteString(w, `"`)
	}
	io.WriteString(w, tail)
}

var errAltered = errors.New("the document was altered")

// parseExport returns the journal's lines from a document that this service or
// the stage-1 service made.
//
// A stage-1 document has one chunk and a checksum of its own. Its lines need no
// conversion. They are requests and their answers: a request without an
// ecosystem means plain here, so replaying it gives the stage-2 state, and its
// answer is kept as it was given.
func parseExport(raw []byte) (io.Reader, error) {
	o := parseObject(raw)
	format := o.text("format", func(s string) bool { return s == exportFormat || s == stage1Format })
	sum := o.text("sha256", nonEmpty)
	var chunks []string
	if format == stage1Format {
		chunks = []string{o.text("data", nonEmpty)}
	} else {
		for _, v := range o.list("data") {
			s, ok := v.(string)
			if !ok {
				o.fail("data must hold strings")
			}
			chunks = append(chunks, s)
		}
	}
	if err := o.done(); err != nil {
		return nil, err
	}

	var packed []io.Reader
	var sums [][sha256.Size]byte
	for _, c := range chunks {
		sums = append(sums, sha256.Sum256([]byte(c)))
		packed = append(packed, base64.NewDecoder(base64.StdEncoding, strings.NewReader(c)))
	}
	want := exportChecksum(sums)
	if format == stage1Format {
		whole := sha256.Sum256([]byte(stage1Format + "\n" + chunks[0]))
		want = hex.EncodeToString(whole[:])
	}
	if sum != want {
		return nil, errAltered
	}
	return gzip.NewReader(io.MultiReader(packed...))
}
