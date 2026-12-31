package vayu

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// Kavach P3 — SealedStore: blind-by-default records over any KV.
//
// Records are stored as sealed fields (envelope encryption, AAD-bound to
// tenant|subject|table|field) plus an optional blind index for equality
// lookup. The KV itself — disk, replica, backup — only ever sees
// ciphertext, labels, and truncated HMAC indexes. Destroying a subject
// key (ShredSubject) makes that subject's records unrecoverable even if
// the raw stored bytes are restored from backup.
//
// Blind-index leakage (documented budget): deterministic per
// tenant+table+field, so equality and frequency of the indexed value
// leak to anyone holding the index entries; guessing requires the MAC
// key. Truncation length is configurable on the Sealer
// (WithBlindIndexBytes, default 16). No order/range leakage: range
// searchable encryption is deliberately not offered.
//
// Lean-path invariant: opt-in only.

var ErrKVNotFound = errors.New("vayu: key not found in KV store")

// SealedKV is the minimal storage surface SealedStore needs. List
// returns keys with the given prefix.
type SealedKV interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]string, error)
}

// MemorySealedKV is an in-memory SealedKV for dev/tests/examples. It
// copies values in and out so callers cannot alias stored bytes.
type MemorySealedKV struct {
	mu sync.Mutex
	m  map[string][]byte
}

// NewMemorySealedKV returns an empty in-memory KV.
func NewMemorySealedKV() *MemorySealedKV { return &MemorySealedKV{m: map[string][]byte{}} }

func (kv *MemorySealedKV) Get(ctx context.Context, key string) ([]byte, error) {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	v, ok := kv.m[key]
	if !ok {
		return nil, ErrKVNotFound
	}
	return append([]byte(nil), v...), nil
}

func (kv *MemorySealedKV) Put(ctx context.Context, key string, value []byte) error {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	kv.m[key] = append([]byte(nil), value...)
	return nil
}

func (kv *MemorySealedKV) Delete(ctx context.Context, key string) error {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	delete(kv.m, key)
	return nil
}

func (kv *MemorySealedKV) List(ctx context.Context, prefix string) ([]string, error) {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	var out []string
	for k := range kv.m {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// SealedRecord is a decrypted record. Fields are plaintext: the caller
// owns label checks before letting them cross a sink (see
// GetSealedForSink / CheckSink).
type SealedRecord struct {
	Tenant  string
	Subject string
	Table   string
	ID      string
	Label   Label
	Fields  map[string][]byte
}

// storedRecord is the on-disk form: ciphertext + label + index only.
type storedRecord struct {
	V          int               `json:"v"`
	Tenant     string            `json:"tenant"`
	Subject    string            `json:"subject,omitempty"`
	Table      string            `json:"table"`
	ID         string            `json:"id"`
	Label      storedLabel       `json:"label"`
	Fields     map[string]string `json:"fields"` // field -> base64 sealed bytes
	IndexField string            `json:"index_field,omitempty"`
	IndexHex   string            `json:"index_hex,omitempty"`
}

type storedLabel struct {
	Class     LabelClass `json:"class"`
	Purpose   string     `json:"purpose,omitempty"`
	Residency string     `json:"residency,omitempty"`
}

// SealedStore wraps a SealedKV with sealing, labels, and blind indexes.
type SealedStore struct {
	kv        SealedKV
	sealer    *Sealer
	clearance LabelClass // store sink clearance; default Confidential
}

// SealedStoreOption configures a SealedStore.
type SealedStoreOption func(*SealedStore)

// WithStoreClearance sets the store sink clearance. Default is
// Confidential: storing Restricted records requires explicitly opting
// into a Restricted-cleared store.
func WithStoreClearance(c LabelClass) SealedStoreOption {
	return func(s *SealedStore) { s.clearance = c }
}

// NewSealedStore builds a SealedStore over kv using sealer.
func NewSealedStore(kv SealedKV, sealer *Sealer, opts ...SealedStoreOption) (*SealedStore, error) {
	if kv == nil || sealer == nil {
		return nil, errors.New("vayu: NewSealedStore requires a KV and a Sealer")
	}
	s := &SealedStore{kv: kv, sealer: sealer, clearance: LabelConfidential}
	for _, o := range opts {
		o(s)
	}
	if s.clearance > LabelRestricted {
		return nil, fmt.Errorf("vayu: invalid store clearance %d", s.clearance)
	}
	return s, nil
}

func escSeg(s string) string { return url.PathEscape(s) }

func recordKey(tenant, table, id string) string {
	return "sealed/" + escSeg(tenant) + "/" + escSeg(table) + "/" + escSeg(id)
}

func indexPrefix(tenant, table, field, indexHex string) string {
	return "bidx/" + escSeg(tenant) + "/" + escSeg(table) + "/" + escSeg(field) + "/" + indexHex + "/"
}

func indexKey(tenant, table, field, indexHex, id string) string {
	return indexPrefix(tenant, table, field, indexHex) + escSeg(id)
}

// PutSealed seals fields and stores the record. If subject is non-empty
// fields are sealed under the subject KEK (crypto-shreddable per
// subject); otherwise under the tenant KEK. If indexField names a field
// in fields, a blind index entry for its value is stored for
// LookupByIndex. The label is checked against the store sink first.
func (s *SealedStore) PutSealed(ctx context.Context, tenant, subject, table, id string, label Label, fields map[string][]byte, indexField string) error {
	if tenant == "" || table == "" || id == "" {
		return errors.New("vayu: PutSealed requires tenant, table and id")
	}
	if len(fields) == 0 {
		return errors.New("vayu: PutSealed requires at least one field")
	}
	if label.Tenant == "" {
		label.Tenant = tenant
	}
	if label.Tenant != tenant {
		return fmt.Errorf("%w: label tenant %q vs record tenant %q", ErrLabelTenantMismatch, label.Tenant, tenant)
	}
	if err := CheckSink(label, s.clearance, SinkStore); err != nil {
		return err
	}
	rec := storedRecord{
		V: 1, Tenant: tenant, Subject: subject, Table: table, ID: id,
		Label:  storedLabel{Class: label.Class, Purpose: label.Purpose, Residency: label.Residency},
		Fields: make(map[string]string, len(fields)),
	}
	for name, pt := range fields {
		var sealed []byte
		var err error
		if subject != "" {
			sealed, err = s.sealer.SealFieldForSubject(ctx, tenant, subject, table, name, pt)
		} else {
			sealed, err = s.sealer.SealField(ctx, tenant, table, name, pt)
		}
		if err != nil {
			return err
		}
		rec.Fields[name] = base64.StdEncoding.EncodeToString(sealed)
	}
	if indexField != "" {
		value, ok := fields[indexField]
		if !ok {
			return fmt.Errorf("vayu: index field %q not present in fields", indexField)
		}
		hexIdx, err := s.sealer.BlindIndexHex(ctx, tenant, table+"/"+indexField, value)
		if err != nil {
			return err
		}
		rec.IndexField = indexField
		rec.IndexHex = hexIdx
	}
	// Remove a stale index entry if this record previously indexed a
	// different value.
	if old, err := s.getStored(ctx, tenant, table, id); err == nil && old.IndexHex != "" &&
		(old.IndexHex != rec.IndexHex || old.IndexField != rec.IndexField) {
		_ = s.kv.Delete(ctx, indexKey(tenant, table, old.IndexField, old.IndexHex, id))
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := s.kv.Put(ctx, recordKey(tenant, table, id), raw); err != nil {
		return err
	}
	if rec.IndexHex != "" {
		if err := s.kv.Put(ctx, indexKey(tenant, table, rec.IndexField, rec.IndexHex, id),
			[]byte(recordKey(tenant, table, id))); err != nil {
			return err
		}
	}
	return nil
}

func (s *SealedStore) getStored(ctx context.Context, tenant, table, id string) (storedRecord, error) {
	raw, err := s.kv.Get(ctx, recordKey(tenant, table, id))
	if err != nil {
		return storedRecord{}, err
	}
	var rec storedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return storedRecord{}, fmt.Errorf("%w: stored record corrupt", ErrSealFormat)
	}
	if rec.Tenant != tenant || rec.Table != table || rec.ID != id {
		// Record transplanted under another key: refuse before decrypt.
		return storedRecord{}, fmt.Errorf("%w: stored record identity mismatch", ErrLabelTenantMismatch)
	}
	return rec, nil
}

func (s *SealedStore) openStored(ctx context.Context, rec storedRecord) (SealedRecord, error) {
	out := SealedRecord{
		Tenant: rec.Tenant, Subject: rec.Subject, Table: rec.Table, ID: rec.ID,
		Label:  Label{Tenant: rec.Tenant, Class: rec.Label.Class, Purpose: rec.Label.Purpose, Residency: rec.Label.Residency},
		Fields: make(map[string][]byte, len(rec.Fields)),
	}
	for name, enc := range rec.Fields {
		sealed, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return SealedRecord{}, ErrSealFormat
		}
		var pt []byte
		if rec.Subject != "" {
			pt, err = s.sealer.OpenFieldForSubject(ctx, rec.Tenant, rec.Subject, rec.Table, name, sealed)
		} else {
			pt, err = s.sealer.OpenField(ctx, rec.Tenant, rec.Table, name, sealed)
		}
		if err != nil {
			return SealedRecord{}, err
		}
		out.Fields[name] = pt
	}
	return out, nil
}

// GetSealed decrypts a record for in-process use. Before the plaintext
// crosses a boundary, check the record label (or use GetSealedForSink).
func (s *SealedStore) GetSealed(ctx context.Context, tenant, table, id string) (SealedRecord, error) {
	rec, err := s.getStored(ctx, tenant, table, id)
	if err != nil {
		return SealedRecord{}, err
	}
	return s.openStored(ctx, rec)
}

// GetSealedForSink decrypts only if the record label may flow to sink;
// the check runs before any decryption.
func (s *SealedStore) GetSealedForSink(ctx context.Context, tenant, table, id string, sink Sink) (SealedRecord, error) {
	rec, err := s.getStored(ctx, tenant, table, id)
	if err != nil {
		return SealedRecord{}, err
	}
	label := Label{Tenant: rec.Tenant, Class: rec.Label.Class, Purpose: rec.Label.Purpose, Residency: rec.Label.Residency}
	if sink.Tenant == "" {
		sink.Tenant = tenant
	}
	if err := CheckSinkFor(label, sink); err != nil {
		return SealedRecord{}, err
	}
	return s.openStored(ctx, rec)
}

// GetSealedRaw returns the stored bytes exactly as persisted (backup /
// audit / restore testing). It contains no plaintext.
func (s *SealedStore) GetSealedRaw(ctx context.Context, tenant, table, id string) ([]byte, error) {
	return s.kv.Get(ctx, recordKey(tenant, table, id))
}

// RestoreRaw writes previously backed-up stored bytes back. Identity in
// the bytes must match tenant/table/id. Restoring after a subject shred
// restores ciphertext only — Open still fails, which is the point.
func (s *SealedStore) RestoreRaw(ctx context.Context, tenant, table, id string, raw []byte) error {
	var rec storedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return ErrSealFormat
	}
	if rec.Tenant != tenant || rec.Table != table || rec.ID != id {
		return fmt.Errorf("%w: restore identity mismatch", ErrLabelTenantMismatch)
	}
	if err := s.kv.Put(ctx, recordKey(tenant, table, id), append([]byte(nil), raw...)); err != nil {
		return err
	}
	if rec.IndexHex != "" {
		return s.kv.Put(ctx, indexKey(tenant, table, rec.IndexField, rec.IndexHex, id),
			[]byte(recordKey(tenant, table, id)))
	}
	return nil
}

// LookupIDsByIndex returns record ids whose indexField equals value,
// via the blind index. Candidates may include truncation false
// positives; LookupByIndex filters them by opening.
func (s *SealedStore) LookupIDsByIndex(ctx context.Context, tenant, table, field string, value []byte) ([]string, error) {
	hexIdx, err := s.sealer.BlindIndexHex(ctx, tenant, table+"/"+field, value)
	if err != nil {
		return nil, err
	}
	keys, err := s.kv.List(ctx, indexPrefix(tenant, table, field, hexIdx))
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		seg := k[strings.LastIndex(k, "/")+1:]
		id, err := url.PathUnescape(seg)
		if err != nil {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

// LookupByIndex returns decrypted records whose indexField equals
// value, filtering blind-index false positives by exact comparison.
func (s *SealedStore) LookupByIndex(ctx context.Context, tenant, table, field string, value []byte) ([]SealedRecord, error) {
	ids, err := s.LookupIDsByIndex(ctx, tenant, table, field, value)
	if err != nil {
		return nil, err
	}
	var out []SealedRecord
	for _, id := range ids {
		rec, err := s.GetSealed(ctx, tenant, table, id)
		if err != nil {
			return nil, err
		}
		if string(rec.Fields[field]) == string(value) {
			out = append(out, rec)
		}
	}
	return out, nil
}

// DeleteSealed removes a record and its blind-index entry.
func (s *SealedStore) DeleteSealed(ctx context.Context, tenant, table, id string) error {
	if rec, err := s.getStored(ctx, tenant, table, id); err == nil && rec.IndexHex != "" {
		_ = s.kv.Delete(ctx, indexKey(tenant, table, rec.IndexField, rec.IndexHex, id))
	}
	return s.kv.Delete(ctx, recordKey(tenant, table, id))
}

// RotateAll re-wraps every DEK in a tenant table under the current KEK
// version (after Sealer.RotateTenantKey / subject key rotation).
// Returns the number of records rotated. Blind indexes are untouched.
func (s *SealedStore) RotateAll(ctx context.Context, tenant, table string) (int, error) {
	keys, err := s.kv.List(ctx, "sealed/"+escSeg(tenant)+"/"+escSeg(table)+"/")
	if err != nil {
		return 0, err
	}
	rotated := 0
	for _, key := range keys {
		raw, err := s.kv.Get(ctx, key)
		if err != nil {
			return rotated, err
		}
		var rec storedRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return rotated, ErrSealFormat
		}
		for name, enc := range rec.Fields {
			sealed, err := base64.StdEncoding.DecodeString(enc)
			if err != nil {
				return rotated, ErrSealFormat
			}
			var out []byte
			if rec.Subject != "" {
				out, err = s.sealer.RewrapFieldForSubject(ctx, rec.Tenant, rec.Subject, sealed)
			} else {
				out, err = s.sealer.RewrapField(ctx, rec.Tenant, rec.Table, name, sealed)
			}
			if err != nil {
				return rotated, err
			}
			rec.Fields[name] = base64.StdEncoding.EncodeToString(out)
		}
		raw, err = json.Marshal(rec)
		if err != nil {
			return rotated, err
		}
		if err := s.kv.Put(ctx, key, raw); err != nil {
			return rotated, err
		}
		rotated++
	}
	return rotated, nil
}

// ShredSubject crypto-shreds a subject and deletes their records and
// index entries in this store. Approval/cooling-off/ledger semantics
// are Sealer.ShredSubject's. Record deletion is hygiene (O(tenant
// records) scan); erasure does not depend on it — restored backups of
// the raw bytes still cannot be opened once the key is destroyed.
func (s *SealedStore) ShredSubject(ctx context.Context, tenant, subject string, approval ShredApproval) error {
	if err := s.sealer.ShredSubject(ctx, tenant, subject, approval); err != nil {
		return err
	}
	keys, err := s.kv.List(ctx, "sealed/"+escSeg(tenant)+"/")
	if err != nil {
		return err
	}
	for _, key := range keys {
		raw, err := s.kv.Get(ctx, key)
		if err != nil {
			continue
		}
		var rec storedRecord
		if json.Unmarshal(raw, &rec) != nil || rec.Subject != subject {
			continue
		}
		if rec.IndexHex != "" {
			_ = s.kv.Delete(ctx, indexKey(rec.Tenant, rec.Table, rec.IndexField, rec.IndexHex, rec.ID))
		}
		if err := s.kv.Delete(ctx, key); err != nil {
			return err
		}
	}
	return nil
}
