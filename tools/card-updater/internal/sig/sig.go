package sig

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const Algorithm = "SLH-DSA-SHA2-128s"

var oidSLHDSASHA2128s = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}

type Key struct {
	ID     string
	Status string
	pub    slhdsa.PublicKey
	NotBefore, NotAfter time.Time
}

type spki struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func ParseSPKI(der []byte) (Key, error) {
	var info spki
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return Key{}, fmt.Errorf("public key: %w", err)
	}
	if len(rest) != 0 {
		return Key{}, errors.New("public key: trailing data")
	}
	if !info.Algorithm.Algorithm.Equal(oidSLHDSASHA2128s) {
		return Key{}, fmt.Errorf("public key: algorithm %v is not %s", info.Algorithm.Algorithm, Algorithm)
	}
	k := Key{pub: slhdsa.PublicKey{ID: slhdsa.SHA2_128s}, Status: "current"}
	if err := k.pub.UnmarshalBinary(info.PublicKey.RightAlign()); err != nil {
		return Key{}, fmt.Errorf("public key: %w", err)
	}
	sum := sha256.Sum256(der)
	k.ID = "sha256:" + hex.EncodeToString(sum[:])
	return k, nil
}

func ParsePEM(data []byte) (Key, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return Key{}, errors.New("public key: no PEM PUBLIC KEY block")
	}
	return ParseSPKI(block.Bytes)
}

func (k Key) UsableAt(when time.Time) bool {
	if k.Status == "retired" || k.Status == "revoked" {
		return false
	}
	if !k.NotBefore.IsZero() && when.Before(k.NotBefore) {
		return false
	}
	if !k.NotAfter.IsZero() && when.After(k.NotAfter) {
		return false
	}
	return true
}

func (k Key) Verify(payload, signature []byte) bool {
	return slhdsa.Verify(&k.pub, slhdsa.NewMessage(payload), signature, nil)
}

type Store struct {
	keys []Key
}

func NewStore(anchors ...Key) *Store {
	return &Store{keys: append([]Key(nil), anchors...)}
}

func (s *Store) Keys() []Key { return append([]Key(nil), s.keys...) }

func (s *Store) VerifyAny(payload, signature []byte, when time.Time) (Key, error) {
	tried := 0
	for _, k := range s.keys {
		if !k.UsableAt(when) {
			continue
		}
		tried++
		if k.Verify(payload, signature) {
			return k, nil
		}
	}
	return Key{}, fmt.Errorf("signature does not match any of %d trusted key(s)", tried)
}

type keysetDoc struct {
	Schema   int    `json:"schema"`
	Sequence int    `json:"sequence"`
	Current  string `json:"current"`
	Keys     []struct {
		ID        string `json:"id"`
		Algorithm string `json:"algorithm"`
		SPKI      string `json:"spki"`
		Status    string `json:"status"`
		NotBefore string `json:"not_before"`
		NotAfter  string `json:"not_after"`
	} `json:"keys"`
}

func (s *Store) AddKeyset(payload, signature []byte, when time.Time) error {
	if _, err := s.VerifyAny(payload, signature, when); err != nil {
		return fmt.Errorf("keyset: %w", err)
	}
	var doc keysetDoc
	dec := json.NewDecoder(bytes.NewReader(payload))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("keyset: %w", err)
	}
	byID := map[string]int{}
	for i, k := range s.keys {
		byID[k.ID] = i
	}
	for _, e := range doc.Keys {
		if e.Algorithm != Algorithm {
			continue
		}
		if i, ok := byID[e.ID]; ok {
			if e.Status == "retired" || e.Status == "revoked" {
				s.keys[i].Status = e.Status
			}
			continue
		}
		if e.Status == "retired" || e.Status == "revoked" {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(e.SPKI)
		if err != nil {
			continue
		}
		k, err := ParseSPKI(der)
		if err != nil || k.ID != e.ID {
			continue
		}
		k.Status = e.Status
		k.NotBefore, _ = time.Parse(time.RFC3339Nano, e.NotBefore)
		k.NotAfter, _ = time.Parse(time.RFC3339Nano, e.NotAfter)
		byID[k.ID] = len(s.keys)
		s.keys = append(s.keys, k)
	}
	return nil
}
