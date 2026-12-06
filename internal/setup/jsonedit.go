package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ErrNotStrictJSON means the file has comments, trailing commas or other
// non-JSON content; it must not be edited by this tool.
var ErrNotStrictJSON = errors.New("not strict JSON (comments, trailing commas or invalid syntax)")

type jsonState int

const (
	stateAdded jsonState = iota
	stateReplaced
	stateExists
)

type member struct {
	Key string
	Val json.RawMessage
}

// object is a JSON object that keeps member order and raw member values, so
// everything we do not touch round-trips byte for byte (numbers included).
type object []member

func parseObject(b []byte) (object, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	obj := object{}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := kt.(string)
		if seen[k] {
			return nil, fmt.Errorf("duplicate key %q", k)
		}
		seen[k] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		obj = append(obj, member{k, raw})
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the JSON object")
	}
	return obj, nil
}

func (o object) index(k string) int {
	for i, m := range o {
		if m.Key == k {
			return i
		}
	}
	return -1
}

func quote(s string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func (o object) render() []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(quote(m.Key))
		b.WriteByte(':')
		b.Write(m.Val)
	}
	b.WriteByte('}')
	return b.Bytes()
}

func setIn(o object, path []string, name string, entry json.RawMessage, force bool) (object, jsonState, error) {
	if len(path) == 0 {
		i := o.index(name)
		switch {
		case i < 0:
			return append(o, member{name, entry}), stateAdded, nil
		case !force:
			return o, stateExists, nil
		default:
			o[i].Val = entry
			return o, stateReplaced, nil
		}
	}
	i := o.index(path[0])
	var child object
	if i >= 0 {
		var err error
		if child, err = parseObject(o[i].Val); err != nil {
			return nil, 0, fmt.Errorf("%q is not a JSON object: %w", path[0], err)
		}
	} else {
		child = object{}
	}
	child, st, err := setIn(child, path[1:], name, entry, force)
	if err != nil || st == stateExists {
		return o, st, err
	}
	if i < 0 {
		return append(o, member{path[0], child.render()}), st, nil
	}
	o[i].Val = child.render()
	return o, st, nil
}

// setJSON sets root...[name] = entry in doc and returns the new document
// (2-space indented, trailing newline). Only that one key changes; every other
// key keeps its position and raw value. doc may be empty. With stateExists the
// returned document is nil and nothing should be written.
func setJSON(doc []byte, root []string, name string, entry []byte, force bool) ([]byte, jsonState, error) {
	bom := bytes.HasPrefix(doc, []byte("\xef\xbb\xbf"))
	if bom {
		doc = doc[3:]
	}
	if len(bytes.TrimSpace(doc)) == 0 {
		doc = []byte("{}")
	}
	if !json.Valid(doc) {
		return nil, 0, ErrNotStrictJSON
	}
	top, err := parseObject(doc)
	if err != nil {
		return nil, 0, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, entry); err != nil {
		return nil, 0, err
	}
	top, st, err := setIn(top, root, name, compact.Bytes(), force)
	if err != nil || st == stateExists {
		return nil, st, err
	}
	var out bytes.Buffer
	if bom {
		out.WriteString("\xef\xbb\xbf")
	}
	if err := json.Indent(&out, top.render(), "", "  "); err != nil {
		return nil, 0, err
	}
	out.WriteByte('\n')
	res := out.Bytes()
	if bytes.Contains(doc, []byte("\r\n")) {
		res = bytes.ReplaceAll(res, []byte("\n"), []byte("\r\n"))
	}
	return res, st, nil
}

// hasJSONEntry reports whether root...[name] exists in doc.
func hasJSONEntry(doc []byte, root []string, name string) (bool, error) {
	if !json.Valid(bytes.TrimPrefix(doc, []byte("\xef\xbb\xbf"))) {
		return false, ErrNotStrictJSON
	}
	o, err := parseObject(bytes.TrimPrefix(doc, []byte("\xef\xbb\xbf")))
	if err != nil {
		return false, err
	}
	for _, k := range root {
		i := o.index(k)
		if i < 0 {
			return false, nil
		}
		if o, err = parseObject(o[i].Val); err != nil {
			return false, nil
		}
	}
	return o.index(name) >= 0, nil
}
