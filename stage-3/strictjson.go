package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// object reads the fields of one JSON object strictly: exact names, exact
// types, nothing missing and nothing extra. The first fault is kept and every
// later read returns a zero value.
type object struct {
	fields map[string]any
	read   int
	err    error
}

// parseObject reads raw as exactly one JSON object.
func parseObject(raw []byte) *object {
	if !utf8.Valid(raw) {
		return &object{err: errors.New("the body is not UTF-8")}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return &object{err: errors.New("the body is not JSON")}
	}
	if _, err := dec.Token(); err != io.EOF {
		return &object{err: errors.New("the body holds more than one JSON value")}
	}
	return asObject("the body", v)
}

func asObject(what string, v any) *object {
	fields, ok := v.(map[string]any)
	if !ok {
		return &object{err: fmt.Errorf("%s must be an object", what)}
	}
	return &object{fields: fields}
}

func (o *object) fail(format string, args ...any) {
	if o.err == nil {
		o.err = fmt.Errorf(format, args...)
	}
}

func (o *object) has(name string) bool {
	_, ok := o.fields[name]
	return ok
}

// take returns the field name, which must be present.
func (o *object) take(name string) any {
	v, ok := o.fields[name]
	if !ok {
		o.fail("%s is missing", name)
		return nil
	}
	o.read++
	return v
}

// done reports the first fault, or a field that nothing has read.
func (o *object) done() error {
	if o.err == nil && o.read != len(o.fields) {
		o.fail("there is a field that is not allowed here")
	}
	return o.err
}

func (o *object) integer(name string, low, high int64) int64 {
	n, ok := asInteger(o.take(name))
	if !ok || n < low || n > high {
		o.fail("%s must be an integer from %d to %d", name, low, high)
		return 0
	}
	return n
}

// asInteger accepts JSON integer literals only, not 1.0 or 1e3.
func asInteger(v any) (int64, bool) {
	number, ok := v.(json.Number)
	if !ok || strings.ContainsAny(string(number), ".eE") {
		return 0, false
	}
	n, err := strconv.ParseInt(string(number), 10, 64)
	return n, err == nil
}

func (o *object) text(name string, valid func(string) bool) string {
	s, ok := o.take(name).(string)
	if !ok || !valid(s) {
		o.fail("%s is not valid", name)
		return ""
	}
	return s
}

func (o *object) list(name string) []any {
	l, ok := o.take(name).([]any)
	if !ok {
		o.fail("%s must be a list", name)
	}
	return l
}

// object reads a field that is an object, handing it to read.
func (o *object) object(name string, read func(*object)) {
	item := asObject("it", o.take(name))
	read(item)
	if err := item.done(); err != nil {
		o.fail("%s: %v", name, err)
	}
}

// objects reads a list of objects, handing each to read.
func (o *object) objects(name string, read func(*object)) {
	for i, v := range o.list(name) {
		item := asObject("an entry", v)
		read(item)
		if err := item.done(); err != nil {
			o.fail("%s[%d]: %v", name, i, err)
			return
		}
	}
}
