package disk

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
)

type plistValue = plistDict

type plistDict map[string]any

func (d plistDict) str(k string) string { s, _ := d[k].(string); return s }
func (d plistDict) bool(k string) bool  { b, _ := d[k].(bool); return b }
func (d plistDict) int(k string) int64  { n, _ := d[k].(int64); return n }
func (d plistDict) array(k string) []any {
	a, _ := d[k].([]any)
	return a
}

func parsePlist(data []byte) (plistDict, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("plist: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
			v, err := plistDictBody(dec)
			if err != nil {
				return nil, err
			}
			return v, nil
		}
	}
}

func plistElement(dec *xml.Decoder, se xml.StartElement) (any, error) {
	switch se.Name.Local {
	case "dict":
		return plistDictBody(dec)
	case "array":
		var arr []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				v, err := plistElement(dec, t)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			case xml.EndElement:
				return arr, nil
			}
		}
	case "true", "false":
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return se.Name.Local == "true", nil
	default:
		var text string
		if err := dec.DecodeElement(&text, &se); err != nil {
			return nil, err
		}
		text = strings.TrimSpace(text)
		if se.Name.Local == "integer" {
			n, err := strconv.ParseInt(text, 10, 64)
			if err != nil {
				return nil, err
			}
			return n, nil
		}
		return text, nil
	}
}

func plistDictBody(dec *xml.Decoder) (plistDict, error) {
	d := plistDict{}
	var key string
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "key" {
				if err := dec.DecodeElement(&key, &t); err != nil {
					return nil, err
				}
				continue
			}
			v, err := plistElement(dec, t)
			if err != nil {
				return nil, err
			}
			d[key] = v
		case xml.EndElement:
			return d, nil
		}
	}
}
