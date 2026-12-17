package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
)

// The export is the journal itself, compressed, in a JSON document of strings
// only: no JSON parser can change them, and the checksum shows any other change.

const (
	exportFormat = "exposure-journal-2"
	// stage1Format is what the stage-1 service writes. See parseExport.
	stage1Format = "exposure-journal-1"
)

type exportDocument struct {
	Format string `json:"format"`
	Data   string `json:"data"`
	SHA256 string `json:"sha256"`
}

func exportChecksum(format, data string) string {
	sum := sha256.Sum256([]byte(format + "\n" + data))
	return hex.EncodeToString(sum[:])
}

func exportHistory(h history) exportDocument {
	data := base64.StdEncoding.EncodeToString(bytes.Join(append(h.packed[:len(h.packed):len(h.packed)], pack(h.tail)), nil))
	return exportDocument{exportFormat, data, exportChecksum(exportFormat, data)}
}

// parseExport returns the journal's lines from a document that this service or
// the stage-1 service made.
//
// A stage-1 document needs no conversion. Its records are requests and their
// answers: a request without an ecosystem means plain here, so replaying it
// gives the stage-2 state, and its answer is kept as it was given.
func parseExport(raw []byte) ([]byte, error) {
	o := parseObject(raw)
	format := o.text("format", func(s string) bool { return s == exportFormat || s == stage1Format })
	data := o.text("data", nonEmpty)
	sum := o.text("sha256", nonEmpty)
	if err := o.done(); err != nil {
		return nil, err
	}
	if sum != exportChecksum(format, data) {
		return nil, errors.New("the document was altered")
	}
	packed, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}
