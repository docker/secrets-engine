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
	"maps"
	"sync"

	kc "github.com/docker/secrets-engine/store/keychain/internal/go-keychain"

	"github.com/docker/secrets-engine/secrets"
)

var (
	ErrInteractionNotAllowed = errors.New("cannot prompt the user for password")
	ErrAuthFailed            = errors.New("user incorrectly enterered their credentials")
)

type keychainStore[T secrets.Secret] struct {
	mu                        sync.Mutex
	serviceGroup              string
	serviceName               string
	factory                   secrets.Factory[T]
	useDataProtectionKeychain bool
}

func (k *keychainStore[T]) setUseDataProtectionKeychain(v bool) {
	k.useDataProtectionKeychain = v
}

// scope restricts item to the store's service.
//
// It names the access group only for the data protection keychain. The login
// keychain ignores access groups, and naming one without a matching
// keychain-access-groups entitlement makes secd log errSecMissingEntitlement.
//
// It always states which keychain to use. Left unset, the system also asks
// the data protection keychain, where secd logs the same error for a binary
// without an application identifier.
func (k *keychainStore[T]) scope(item *kc.Item) {
	item.SetService(k.serviceName)
	if !k.useDataProtectionKeychain {
		item.SetUseDataProtectionKeychain(kc.UseDataProtectionKeychainNo)
		return
	}
	item.SetAccessGroup(k.serviceGroup)
	item.SetUseDataProtectionKeychain(kc.UseDataProtectionKeychainYes)
}

// ensureAvailable is the macOS no-op of the per-platform availability hook New
// calls. The macOS Keychain is always available to a logged-in user, so New
// never returns ErrKeychainUnavailable here. ctx is unused on macOS.
func ensureAvailable(_ context.Context) error { return nil }

// newKeychainItem creates a new keychain item with valid default parameters.
//
// It uses a generic password class, which is suitable for most use cases.
//
// By default, the item will only return one secret when queried.
//
// The id parameter can be empty, in which case the item will search based on
// the store's scope, but not the item label or account.
func newKeychainItem[T secrets.Secret](id string, k *keychainStore[T]) kc.Item {
	item := kc.NewItem()
	// generic password is used here as we don't know what we are storing
	// the main difference between a generic and internet password is the
	// addition of a server URL
	item.SetSecClass(kc.SecClassGenericPassword)
	// MatchLimitOne is used to ensure we only get one item back when querying
	// set this to MatchLimitAll if you want to retrieve all items
	item.SetMatchLimit(kc.MatchLimitOne)
	item.SetAccessible(kc.AccessibleAfterFirstUnlock)
	item.SetReturnAttributes(true)

	k.scope(&item)

	if id != "" {
		item.SetAccount(id)
	}

	return item
}

// getItemWithData retrieves a keychain item with its data.
//
// It uses the SetReturnData attribute to query for an item with its data.
// It cannot be used with MatchLimitAll, as it will return an error.
// https://developer.apple.com/documentation/security/secitemcopymatching(_:_:)#Discussion
func getItemWithData[T secrets.Secret](id string, k *keychainStore[T]) (*kc.QueryResult, error) {
	item := newKeychainItem(id, k)
	item.SetReturnData(true)

	results, err := kc.QueryItem(item)
	if err != nil {
		return nil, mapKeychainError(err)
	}
	if len(results) == 0 {
		return nil, secrets.ErrNotFound
	}

	return &results[0], nil
}

func convertAttributes(attributes map[string]any) (map[string]string, error) {
	attr := make(map[string]string, len(attributes))
	for k, v := range attributes {
		switch t := v.(type) {
		case string:
			attr[k] = t
		default:
			return nil, fmt.Errorf("attributes of key %s has unsupported type %T", k, t)
		}
	}
	return attr, nil
}

func (k *keychainStore[T]) Delete(_ context.Context, id secrets.ID) error {
	item := newKeychainItem(id.String(), k)
	err := kc.DeleteItem(item)
	if err != nil && !errors.Is(err, kc.ErrorItemNotFound) {
		return mapKeychainError(err)
	}
	return nil
}

func (k *keychainStore[T]) Get(ctx context.Context, id secrets.ID) (secrets.Secret, error) {
	result, err := getItemWithData(id.String(), k)
	if err != nil {
		return nil, err
	}
	defer clear(result.Data)

	attributes, err := convertAttributes(result.Attributes)
	if err != nil {
		return nil, err
	}
	safelyCleanMetadata(attributes)

	secret := k.factory(ctx, id)
	if err := secret.SetMetadata(attributes); err != nil {
		return nil, err
	}
	if err := secret.Unmarshal(result.Data); err != nil {
		return nil, err
	}
	return secret, nil
}

func (k *keychainStore[T]) GetAllMetadata(ctx context.Context) (map[secrets.ID]secrets.Secret, error) {
	item := newKeychainItem("", k)

	// We use the MatchLimitAll attribute to query for multiple items from the
	// store. It cannot be used with item.SetReturnData.
	// https://developer.apple.com/documentation/security/secitemcopymatching(_:_:)#Discussion
	item.SetMatchLimit(kc.MatchLimitAll)

	results, err := kc.QueryItem(item)
	if err != nil {
		return nil, mapKeychainError(err)
	}

	creds := make(map[secrets.ID]secrets.Secret, len(results))
	for _, result := range results {
		id, err := secrets.ParseID(result.Account)
		if err != nil {
			return nil, err
		}
		attributes, err := convertAttributes(result.Attributes)
		if err != nil {
			return nil, err
		}
		safelyCleanMetadata(attributes)

		secret := k.factory(ctx, id)
		if err := secret.SetMetadata(attributes); err != nil {
			return nil, err
		}
		creds[id] = secret
	}
	return creds, nil
}

func (k *keychainStore[T]) Save(_ context.Context, id secrets.ID, secret secrets.Secret) error {
	data, err := secret.Marshal()
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) == 0 {
		return secrets.ErrEmptySecret
	}
	return k.add(id, secret, data)
}

func (k *keychainStore[T]) add(id secrets.ID, secret secrets.Secret, data []byte) error {
	item := newKeychainItem(id.String(), k)
	item.SetData(data)
	// only creation of a secret needs the label attribute.
	// it is a user-friendly name for the item, which is displayed in the keychain UI.
	// https://developer.apple.com/documentation/security/ksecattrlabel
	item.SetLabel(k.itemLabel(id.String()))
	item.SetGenericMetadata(k.genericMetadata(id, secret))

	return mapKeychainError(kc.AddItem(item))
}

func (k *keychainStore[T]) genericMetadata(id secrets.ID, secret secrets.Secret) map[string]any {
	metadata := make(map[string]string)
	maps.Copy(metadata, secret.Metadata())
	safelySetMetadata(k.serviceGroup, k.serviceName, metadata)
	safelySetID(id, metadata)

	metadataAny := make(map[string]any, len(metadata))
	for k, v := range metadata {
		metadataAny[k] = v
	}
	return metadataAny
}

// Upsert updates an existing credential in place and adds it when it does
// not exist yet.
//
// Updating in place keeps the item's access control and partition lists, so
// applications the user allowed to read the item stay allowed. Deleting and
// re-adding it would reset those lists to the calling binary alone.
//
// An empty secret value returns [secrets.ErrEmptySecret] without touching the
// keychain. Another store instance or process can still write the same item
// concurrently, in which case Upsert returns [ErrDuplicateItem].
func (k *keychainStore[T]) Upsert(_ context.Context, id secrets.ID, secret secrets.Secret) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	data, err := secret.Marshal()
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) == 0 {
		return secrets.ErrEmptySecret
	}

	err = k.update(id, secret, data)
	if !errors.Is(err, secrets.ErrNotFound) {
		return err
	}
	return k.add(id, secret, data)
}

func (k *keychainStore[T]) update(id secrets.ID, secret secrets.Secret, data []byte) error {
	// We aren't using newKeychainItem here because we only want to identify the item, not read it.
	query := kc.NewItem()
	query.SetSecClass(kc.SecClassGenericPassword)
	k.scope(&query)
	query.SetAccount(id.String())

	changes := kc.NewItem()
	changes.SetData(data)
	changes.SetGenericMetadata(k.genericMetadata(id, secret))

	return mapKeychainError(kc.UpdateItem(query, changes))
}

func (k *keychainStore[T]) Filter(ctx context.Context, pattern secrets.Pattern) (map[secrets.ID]secrets.Secret, error) {
	// Note: Filter on macOS cannot filter by generic attributes and thus we
	// cannot split the ID and store it in the keychain as parts for later
	// pattern matching.
	// We only have access to:
	// - "Account" (secrets.ID)
	// - "ServiceName" this keychain instances' serviceName
	// - "ServiceGroup" this keychain instances' serviceGroup, on the data
	//   protection keychain only
	//
	// Filtering happens after we have retrieved the secrets from the store
	// based on the above attributes.
	// We then match the IDs against the pattern, 1 by 1.
	// This shouldn't be too expensive since we don't actually retrieve the
	// encrypted secret when fetching many secrets. Only after they match
	// the pattern, do we fetch their data and possibly prompt the user.

	item := newKeychainItem("", k)

	// We use the MatchLimitAll attribute to query for multiple items from the
	// store. It cannot be used with item.SetReturnData.
	// https://developer.apple.com/documentation/security/secitemcopymatching(_:_:)#Discussion
	item.SetMatchLimit(kc.MatchLimitAll)

	results, err := kc.QueryItem(item)
	if err != nil {
		return nil, mapKeychainError(err)
	}

	creds := make(map[secrets.ID]secrets.Secret)
	for _, result := range results {
		// it is possible that someone else has stored secrets in the keychain
		// directly without conforming to the secrets.ID format.
		// We shouldn't error here when these values cannot be retrieved or
		// parsed. Instead we just ignore them and proceed.
		// I guess in future we could at least log them somewhere?
		// but for now, let's just continue with the other items in the store.
		id, err := secrets.ParseID(result.Account)
		if err != nil {
			continue
		}

		// filter out any secrets based on the pattern which we couldn't do
		// with the keychain API
		if !pattern.Match(id) {
			continue
		}

		attr, err := convertAttributes(result.Attributes)
		if err != nil {
			return nil, err
		}
		safelyCleanMetadata(attr)

		secret, err := k.loadSecret(ctx, id, attr)
		if err != nil {
			return nil, err
		}
		creds[id] = secret
	}

	return creds, nil
}

// loadSecret fetches the raw keychain data for id, zeroes it after use,
// and returns a fully populated Secret.
func (k *keychainStore[T]) loadSecret(ctx context.Context, id secrets.ID, attr map[string]string) (secrets.Secret, error) {
	i, err := getItemWithData(id.String(), k)
	if err != nil {
		return nil, err
	}
	defer clear(i.Data)

	secret := k.factory(ctx, id)
	if err := secret.SetMetadata(attr); err != nil {
		return nil, err
	}
	return secret, secret.Unmarshal(i.Data)
}

func mapKeychainError(err error) error {
	if err == nil {
		return nil
	}
	switch err.Error() {
	case kc.ErrorInteractionNotAllowed.Error():
		return ErrInteractionNotAllowed
	case kc.ErrorItemNotFound.Error():
		return secrets.ErrNotFound
	case kc.ErrorAuthFailed.Error():
		return ErrAuthFailed
	case kc.ErrorDuplicateItem.Error():
		return ErrDuplicateItem
	}
	return err
}
