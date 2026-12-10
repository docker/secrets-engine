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
	"maps"
	"slices"
	"strings"

	"github.com/docker/secrets-engine/secrets"
)

var _ secrets.Store = &keychainStore[secrets.Secret]{}

// ErrNoDefaultCollection is returned when the secret service has no usable
// default collection, typically on headless hosts with an uninitialized
// keyring. Linux-only; declared here so callers can reference it without
// build tags.
var ErrNoDefaultCollection = errors.New("no default keychain collection available")

// ErrKeychainUnavailable is returned by New when the keychain backend is
// unreachable (no D-Bus session bus, or no Secret Service daemon), as opposed
// to [ErrNoDefaultCollection] where the backend is reachable. Linux-only.
var ErrKeychainUnavailable = errors.New("keychain backend unavailable")

// ErrCollectionLocked is returned by store operations when the keychain
// collection is locked and could not be unlocked (prompt dismissed, timed out,
// or canceled). The collection still holds the user's credentials. Linux-only.
var ErrCollectionLocked = errors.New("keychain collection is locked")

// ErrDuplicateItem is returned by Save when an item with the same ID already
// exists; use Upsert to overwrite. macOS-only: Windows and Linux update the
// existing item in place.
var ErrDuplicateItem = errors.New("keychain item already exists")

type (
	Option            interface{ apply(any) error }
	optionFunc[K any] func(K) error
)

func (f optionFunc[K]) apply(s K) error { return f(s) }

type darwinOptions interface {
	setUseDataProtectionKeychain(bool)
}

type DarwinOptions optionFunc[darwinOptions]

var errSkipOptions = errors.New("skip unsupported option")

func WithDarwinOptions(opt DarwinOptions) Option {
	return optionFunc[any](func(settings any) error {
		s, ok := settings.(darwinOptions)
		if !ok {
			return errSkipOptions
		}
		return opt(s)
	})
}

// WithUseDataProtectionKeychain stores credentials in the data protection
// keychain, scoped to the service group as their keychain access group, so
// applications entitled for that group can share them.
//
// The calling binary must carry a keychain-access-groups entitlement that
// includes the service group.
func WithUseDataProtectionKeychain() DarwinOptions {
	return func(do darwinOptions) error {
		do.setUseDataProtectionKeychain(true)
		return nil
	}
}

// New creates a new keychain store.
//
// It takes ServiceGroup and ServiceName and a [Factory] as input.
//
// A ServiceGroup is added to an item stored by the keychain under the item's
// attributes and label. Many applications can share the same serviceGroup.
//
// On macOS the service group is the Keychain Access Group of an item only
// with [WithUseDataProtectionKeychain]. It must then match the application's
// Keychain Access Groups, which prevents access from applications outside the
// group.
// https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps#Set-your-apps-access-groups
// Without that option the store uses only the login keychain, which has no
// access groups: the service group only tags the item, and the service name
// alone scopes it.
//
// On Linux the service group is added to the attributes of a secret to tag
// the item. The secrets service API does not have the concept of a scoped item
// per application inside the collection.
// Thus, adding a service group does not prevent other applications from
// accessing the secret.
//
// A ServiceName is a unique name of the application storing credentials, it is
// important to keep the service name unchanged once the service has stored credentials.
// Changing the service name can be done, but would require migrating existing credentials.
//
// [Factory] is a function used to instantiate new secrets of type T.
//
// ctx bounds the eager backend-availability probe New performs before returning
// (see [ErrKeychainUnavailable]). On Linux it bounds the probe's D-Bus
// connection handshake and its NameHasOwner round-trip, and lets the caller
// cancel construction; if ctx carries no deadline, New applies a short internal
// default so construction stays responsive on an unreachable host, and a
// caller-supplied deadline always takes precedence. On macOS/Windows the probe
// is a no-op and ctx is unused. New does not retain ctx: it governs construction
// only, not later store operations.
func New[T secrets.Secret](ctx context.Context, serviceGroup, serviceName string, factory secrets.Factory[T], opts ...Option) (secrets.Store, error) {
	if serviceGroup == "" || serviceName == "" {
		return nil, errors.New("serviceGroup and serviceName are required")
	}

	k := &keychainStore[T]{
		factory:      factory,
		serviceGroup: serviceGroup,
		serviceName:  serviceName,
	}
	for _, opt := range opts {
		err := opt.apply(k)
		if err != nil && errors.Is(err, errSkipOptions) {
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	// Eagerly verify the backend is reachable so callers learn at construction
	// time (via errors.Is(err, ErrKeychainUnavailable)) rather than on the first
	// operation. ensureAvailable is a per-platform hook: it is a no-op on
	// macOS/Windows and probes the secret service on Linux.
	if err := ensureAvailable(ctx); err != nil {
		return nil, err
	}
	return k, nil
}

// itemLabel prefixes a secret ID with the service group and service name
// e.g. group:name:id
func (k *keychainStore[T]) itemLabel(id string) string {
	return k.serviceGroup + ":" + k.serviceName + ":" + id
}

const (
	serviceGroupKey = "service:group"
	serviceNameKey  = "service:name"
	secretIDKey     = "id"
)

// safelySetMetadata is a helper function to keychain providers
// it adds internal metadata as well as prefixes externally defined attribute
// keys with `x_` so that no collissions can ever occur.
func safelySetMetadata(serviceGroup, serviceName string, attributes map[string]string) {
	// we need to collect all keys first otherwise we might double set the prefix
	keys := slices.Collect(maps.Keys(attributes))
	// prefix whatever is already in attributes
	for _, k := range keys {
		attributes["x_"+k] = attributes[k]
		delete(attributes, k)
	}

	attributes[serviceGroupKey] = serviceGroup
	attributes[serviceNameKey] = serviceName
}

// safelyCleanMetadata removes internal metadata and removes the `x_` prefix
// on all keys containing it.
func safelyCleanMetadata(attributes map[string]string) {
	delete(attributes, serviceGroupKey)
	delete(attributes, serviceNameKey)
	delete(attributes, secretIDKey)

	// we need to collect all keys first otherwise we might double set the prefix
	keys := slices.Collect(maps.Keys(attributes))
	for _, key := range keys {
		after, found := strings.CutPrefix(key, "x_")
		// this preserves metadata set by the caller.
		// we are restoring it by stripping the "x_" prefix.
		if found {
			attributes[after] = attributes[key]
		}
		// delete should always happen since we also want to remove attributes
		// there were never prefixed. In this case we are just dropping them
		// entirely. e.g. "xdg:scheme" set by the linux keychain internally.
		delete(attributes, key)
	}
}

// safelySetID stores the id inside the attributes
func safelySetID(id secrets.ID, attributes map[string]string) {
	// first check if the "id" key already exists, it's possibly set by the
	// caller, so we should avoid overwriting it.
	if v, ok := attributes[secretIDKey]; ok {
		attributes["x_"+secretIDKey] = v
	}
	attributes[secretIDKey] = id.String()
}
