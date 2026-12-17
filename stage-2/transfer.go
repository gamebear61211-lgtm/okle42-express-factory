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

const exportFormat = "exposure-journal-1"

type exportDocument struct {
	Format string `json:"format"`
	Data   string `json:"data"`
	SHA256 string `json:"sha256"`
}

func exportChecksum(data string) string {
	sum := sha256.Sum256([]byte(exportFormat + "\n" + data))
	return hex.EncodeToString(sum[:])
}

func exportHistory(h history) exportDocument {
	data := base64.StdEncoding.EncodeToString(bytes.Join(append(h.packed[:len(h.packed):len(h.packed)], pack(h.tail)), nil))
	return exportDocument{exportFormat, data, exportChecksum(data)}
}

// parseExport returns the journal's lines from a document this service made.
func parseExport(raw []byte) ([]byte, error) {
	o := parseObject(raw)
	o.text("format", func(s string) bool { return s == exportFormat })
	data := o.text("data", nonEmpty)
	sum := o.text("sha256", nonEmpty)
	if err := o.done(); err != nil {
		return nil, err
	}
	if sum != exportChecksum(data) {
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
