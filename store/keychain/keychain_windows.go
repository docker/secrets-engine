// Copyright 2025-2026 Docker, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package keychain

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"strconv"
	"strings"

	"github.com/danieljoos/wincred"
	"golang.org/x/sys/windows"

	"github.com/docker/secrets-engine/secrets"
	"github.com/docker/secrets-engine/store/keychain/internal/utf16le"
)

var (
	ErrCredentialBadUsername      = errors.New("credential username is invalid")
	ErrInvalidCredentialFlags     = errors.New("an invalid flag was specified for the flags parameter")
	ErrInvalidCredentialParameter = errors.New("protected field does not match provided value for an existing credential")
	ErrNoLogonSession             = errors.New("logon session does not exist or there is no credential set associated with this logon session")
	sysErrInvalidCredentialFlags  = windows.ERROR_INVALID_FLAGS
	sysErrNoSuchLogonSession      = windows.ERROR_NO_SUCH_LOGON_SESSION
	listCredentials               = wincred.List
	deleteGenericCredential       = func(target string) error {
		return wincred.NewGenericCredential(target).Delete()
	}
)

const (
	// maxBlobSize is the maximum size of a Windows Credential Manager blob
	// (CRED_MAX_CREDENTIAL_BLOB_SIZE = 5 * 512 bytes).
	maxBlobSize = 2560

	// chunkCountKey is stored in the primary credential's attributes when a
	// secret's encoded blob exceeds maxBlobSize and must be split.
	chunkCountKey = "chunk:count"

	// chunkIndexKey is stored in each chunk credential's attributes to
	// identify it as a chunk and record its position.
	chunkIndexKey = "chunk:index"
)

// encodeSecret marshals the secret into a slice of bytes in UTF16 format
func encodeSecret(secret secrets.Secret) ([]byte, error) {
	data, err := secret.Marshal()
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if len(data) == 0 {
		return nil, secrets.ErrEmptySecret
	}

	return utf16le.Encode(data), nil
}

// decodeSecret unmarshals the secret from UTF16 format to UTF8
// secret will contain the unmarshaled value.
func decodeSecret(blob []byte, secret secrets.Secret) error {
	val := utf16le.Decode(blob)
	defer clear(val)

	return secret.Unmarshal(val)
}

// chunkBlob splits blob into consecutive slices each at most size bytes long.
func chunkBlob(blob []byte, size int) [][]byte {
	var chunks [][]byte
	for len(blob) > 0 {
		n := min(size, len(blob))
		chunks = append(chunks, blob[:n])
		blob = blob[n:]
	}
	return chunks
}

// isChunkCredential reports whether the given attributes belong to a chunk
// credential (as opposed to a primary credential).
func isChunkCredential(attrs []wincred.CredentialAttribute) bool {
	for _, attr := range attrs {
		if attr.Keyword == chunkIndexKey {
			return true
		}
	}
	return false
}

type keychainStore[T secrets.Secret] struct {
	serviceGroup string
	serviceName  string
	factory      secrets.Factory[T]
}

// ensureAvailable is the Windows no-op of the per-platform availability hook New
// calls. Windows credential operations fail lazily (ErrNoLogonSession) on first
// use; eager detection is out of scope for this change and can be added later
// behind this same hook without touching the cross-platform contract. ctx is
// unused on Windows.
func ensureAvailable(_ context.Context) error { return nil }

// itemChunkLabel returns the target name for the i-th chunk of a secret.
func (k *keychainStore[T]) itemChunkLabel(id secrets.ID, index int) string {
	return fmt.Sprintf("%s:chunk:%d", k.itemLabel(id.String()), index)
}

// readChunks fetches count chunk credentials for id and concatenates their
// raw CredentialBlob bytes in order.
func (k *keychainStore[T]) readChunks(id secrets.ID, count int) ([]byte, error) {
	var blob []byte
	for i := range count {
		gc, err := wincred.GetGenericCredential(k.itemChunkLabel(id, i))
		if err != nil {
			return nil, mapWindowsCredentialError(err)
		}
		blob = append(blob, gc.CredentialBlob...)
	}
	return blob, nil
}

// isChunkForPrefix reports whether cred is a chunk credential belonging to the
// secret whose chunk target-name prefix is prefix ("<label>:chunk:").
func isChunkForPrefix(cred *wincred.Credential, prefix string) bool {
	if cred == nil || !isChunkCredential(cred.Attributes) {
		return false
	}
	if len(cred.TargetName) <= len(prefix) || !strings.EqualFold(cred.TargetName[:len(prefix)], prefix) {
		return false
	}
	idx, err := strconv.Atoi(cred.TargetName[len(prefix):])
	return err == nil && idx >= 0
}

// deleteChunks removes all chunk credentials for id, including chunks after
// missing gaps (for example after an interrupted rewrite).
// It is safe to call when no chunks exist.
func (k *keychainStore[T]) deleteChunks(id secrets.ID) error {
	credentials, err := listCredentials()
	if err != nil {
		if errors.Is(err, wincred.ErrElementNotFound) {
			return nil
		}
		return mapWindowsCredentialError(err)
	}

	prefix := k.itemLabel(id.String()) + ":chunk:"
	for _, cred := range credentials {
		if !isChunkForPrefix(cred, prefix) {
			continue
		}
		if err := deleteGenericCredential(cred.TargetName); err != nil {
			if errors.Is(err, wincred.ErrElementNotFound) {
				continue
			}
			return mapWindowsCredentialError(err)
		}
	}
	return nil
}

func (k *keychainStore[T]) Delete(_ context.Context, id secrets.ID) error {
	if err := k.deleteChunks(id); err != nil {
		return err
	}
	err := deleteGenericCredential(k.itemLabel(id.String()))
	if err != nil && !errors.Is(err, wincred.ErrElementNotFound) {
		return mapWindowsCredentialError(err)
	}
	return nil
}

func (k *keychainStore[T]) Get(ctx context.Context, id secrets.ID) (secrets.Secret, error) {
	gc, err := wincred.GetGenericCredential(k.itemLabel(id.String()))
	if err != nil {
		return nil, mapWindowsCredentialError(err)
	}

	attributes := mapFromWindowsAttributes(gc.Attributes)

	// Determine the raw UTF-16 blob before safelyCleanMetadata strips chunkCountKey.
	var rawBlob []byte
	if countStr, ok := attributes[chunkCountKey]; ok {
		count, err := strconv.Atoi(countStr)
		if err != nil {
			return nil, fmt.Errorf("invalid chunk count %q: %w", countStr, err)
		}
		rawBlob, err = k.readChunks(id, count)
		if err != nil {
			return nil, err
		}
		defer clear(rawBlob)
	} else {
		rawBlob = gc.CredentialBlob
	}

	safelyCleanMetadata(attributes)

	secret := k.factory(ctx, id)
	if err := secret.SetMetadata(attributes); err != nil {
		return nil, err
	}
	if err := decodeSecret(rawBlob, secret); err != nil {
		return nil, err
	}
	return secret, nil
}

// isServiceCredential checks if a credential attribute contains the
// [serviceGroupKey] and [serviceNameKey] attribute.
//
// The keychainStore serviceGroup and serviceName should match what is stored
// in the attributes.
func isServiceCredential[T secrets.Secret](k *keychainStore[T], attrs []wincred.CredentialAttribute) bool {
	// must have both serviceGroup and serviceName
	var (
		serviceName  string
		serviceGroup string
	)
	for _, attr := range attrs {
		switch attr.Keyword {
		case serviceGroupKey:
			serviceGroup = string(attr.Value)
		case serviceNameKey:
			serviceName = string(attr.Value)
		}
	}
	return strings.EqualFold(serviceGroup, k.serviceGroup) && strings.EqualFold(serviceName, k.serviceName)
}

// findServiceCredentials is an iterator that yields credentials that match the
// service group and service name.
func findServiceCredentials[T secrets.Secret](k *keychainStore[T], pattern secrets.Pattern, credentials []*wincred.Credential) iter.Seq[*wincred.Credential] {
	return func(yield func(cred *wincred.Credential) bool) {
		for _, c := range credentials {
			if isChunkCredential(c.Attributes) {
				continue
			}
			if !isServiceCredential(k, c.Attributes) {
				continue
			}
			id, err := secrets.ParseID(c.UserName)
			if err != nil {
				continue
			}
			if !pattern.Match(id) {
				continue
			}
			if !yield(c) {
				return
			}
		}
	}
}

func mapToWindowsAttributes(attributes map[string]string) []wincred.CredentialAttribute {
	winAttrs := make([]wincred.CredentialAttribute, 0, len(attributes))
	for k, v := range attributes {
		winAttrs = append(winAttrs, wincred.CredentialAttribute{
			Keyword: k,
			Value:   []byte(v),
		})
	}
	return winAttrs
}

func mapFromWindowsAttributes(winAttrs []wincred.CredentialAttribute) map[string]string {
	attributes := make(map[string]string, len(winAttrs))
	for _, attr := range winAttrs {
		attributes[attr.Keyword] = string(attr.Value)
	}
	return attributes
}

func (k *keychainStore[T]) GetAllMetadata(ctx context.Context) (map[secrets.ID]secrets.Secret, error) {
	credentials, err := wincred.List()
	if err != nil {
		return nil, mapWindowsCredentialError(err)
	}

	onlyLabelPrefix := k.itemLabel("")

	// this pattern matches any secret ID that conforms to the secrets engine
	pattern := secrets.MustParsePattern("**")

	results := make(map[secrets.ID]secrets.Secret)
	for cred := range findServiceCredentials(k, pattern, credentials) {
		id, err := secrets.ParseID(strings.ReplaceAll(cred.TargetName, onlyLabelPrefix, ""))
		if err != nil {
			return nil, err
		}

		attributes := mapFromWindowsAttributes(cred.Attributes)
		safelyCleanMetadata(attributes)

		secret := k.factory(ctx, id)
		if err := secret.SetMetadata(attributes); err != nil {
			return nil, err
		}
		results[id] = secret
	}

	return results, nil
}

func (k *keychainStore[T]) Save(_ context.Context, id secrets.ID, secret secrets.Secret) error {
	blob, err := encodeSecret(secret)
	if err != nil {
		return err
	}
	defer clear(blob)

	attributes := make(map[string]string)
	maps.Copy(attributes, secret.Metadata())
	safelySetMetadata(k.serviceGroup, k.serviceName, attributes)
	safelySetID(id, attributes)

	// Always remove stale chunk credentials before writing, so that a
	// previously-chunked secret that now fits in a single blob leaves no
	// orphaned chunk credentials behind (and vice-versa).
	if err := k.deleteChunks(id); err != nil {
		return err
	}

	g := wincred.NewGenericCredential(k.itemLabel(id.String()))
	g.UserName = id.String()
	g.Persist = wincred.PersistLocalMachine

	// the blob is too large, we will chunk it across multiple entries
	if len(blob) > maxBlobSize {
		// Write chunk credentials for the oversized blob.
		chunks := chunkBlob(blob, maxBlobSize)
		for i, chunk := range chunks {
			gc := wincred.NewGenericCredential(k.itemChunkLabel(id, i))
			gc.UserName = id.String()
			gc.CredentialBlob = chunk
			gc.Persist = wincred.PersistLocalMachine
			gc.Attributes = mapToWindowsAttributes(map[string]string{
				chunkIndexKey: strconv.Itoa(i),
			})
			if err := mapWindowsCredentialError(gc.Write()); err != nil {
				return err
			}
		}
		// Write the primary credential with metadata and the chunk count.
		// The blob is stored in chunk credentials only.
		attributes[chunkCountKey] = strconv.Itoa(len(chunks))
	} else {
		g.CredentialBlob = blob
	}

	g.Attributes = mapToWindowsAttributes(attributes)
	return mapWindowsCredentialError(g.Write())
}

func (k *keychainStore[T]) Upsert(ctx context.Context, id secrets.ID, secret secrets.Secret) error {
	return k.Save(ctx, id, secret)
}

func (k *keychainStore[T]) Filter(ctx context.Context, pattern secrets.Pattern) (map[secrets.ID]secrets.Secret, error) {
	// Note: there is no notion of a filter on Windows inside the wincred API.
	// It has no way to even filter on known attributes.
	// This means we need to retrieve the entire list of ALL secrets, that
	// may or may not even be related to our serviceName, serviceGroup, or
	// keychain instance.
	// The performance of this shouldn't be too terrible as we don't fetch
	// the encrypted secret from the keychain unless it matches our pattern.

	credentials, err := wincred.List()
	if err != nil {
		return nil, mapWindowsCredentialError(err)
	}

	onlyLabelPrefix := k.itemLabel("")

	results := make(map[secrets.ID]secrets.Secret)
	for cred := range findServiceCredentials(k, pattern, credentials) {
		// it is possible that someone else has stored secrets in the keychain
		// directly without conforming to the secrets.ID format.
		// We shouldn't error here when these values cannot be retrieved or
		// parsed. Instead we just ignore them and proceed.
		// I guess in future we could at least log them somewhere?
		// but for now, let's just continue with the other items in the store.
		id, err := secrets.ParseID(strings.ReplaceAll(cred.TargetName, onlyLabelPrefix, ""))
		if err != nil {
			continue
		}

		gc, err := wincred.GetGenericCredential(cred.TargetName)
		if err != nil {
			return nil, mapWindowsCredentialError(err)
		}

		secret, err := k.loadSecret(ctx, id, gc)
		if err != nil {
			return nil, err
		}
		results[id] = secret
	}

	return results, nil
}

// loadSecret fetches, decodes, and zeroes the raw blob for id, then
// returns a fully populated Secret. rawBlob is zeroed only when it was
// allocated by readChunks (chunked path); gc.CredentialBlob is not ours.
func (k *keychainStore[T]) loadSecret(ctx context.Context, id secrets.ID, gc *wincred.GenericCredential) (secrets.Secret, error) {
	gcAttributes := mapFromWindowsAttributes(gc.Attributes)

	var (
		rawBlob []byte
		chunked bool
	)
	if countStr, ok := gcAttributes[chunkCountKey]; ok {
		count, err := strconv.Atoi(countStr)
		if err != nil {
			return nil, fmt.Errorf("invalid chunk count %q: %w", countStr, err)
		}
		rawBlob, err = k.readChunks(id, count)
		if err != nil {
			return nil, err
		}
		chunked = true
	} else {
		rawBlob = gc.CredentialBlob
	}
	if chunked {
		defer clear(rawBlob)
	}

	safelyCleanMetadata(gcAttributes)

	secret := k.factory(ctx, id)
	if err := secret.SetMetadata(gcAttributes); err != nil {
		return nil, err
	}

	blob := utf16le.Decode(rawBlob)
	defer clear(blob)

	return secret, secret.Unmarshal(blob)
}

func mapWindowsCredentialError(err error) error {
	switch err {
	case wincred.ErrElementNotFound:
		return secrets.ErrNotFound
	case wincred.ErrBadUsername:
		return ErrCredentialBadUsername
	case wincred.ErrInvalidParameter:
		return ErrInvalidCredentialParameter
	case sysErrInvalidCredentialFlags:
		return ErrInvalidCredentialFlags
	case sysErrNoSuchLogonSession:
		return ErrNoLogonSession
	}
	return err
}
