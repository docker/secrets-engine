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

// The keychain package for Linux uses the org.freedesktop.secret service API
// over dbus.
// For more information on the Secret Service API, see https://specifications.freedesktop.org/secret-service-spec/latest/index.html.
package keychain

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	dbus "github.com/godbus/dbus/v5"

	kc "github.com/docker/secrets-engine/store/keychain/internal/go-keychain/secretservice"

	"github.com/docker/secrets-engine/secrets"
)

const (
	// the default collection in most X11 sessions would be 'login'
	// it is created by default through PAM, see https://wiki.gnome.org/Projects/GnomeKeyring/Pam.
	//
	// NOTE: do not use this directly, always call [getDefaultCollection]
	loginKeychainObjectPath = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")

	// the null/root object path returned by the secret service when an alias is
	// not assigned to any collection. It is syntactically valid (so
	// [dbus.ObjectPath.IsValid] returns true) but does not point at a real
	// collection, so it must be rejected explicitly.
	//
	// https://specifications.freedesktop.org/secret-service-spec/latest/org.freedesktop.Secret.Service.html#org.freedesktop.Secret.Service.ReadAlias
	nullObjectPath = dbus.ObjectPath("/")
)

// secretService is the subset of [kc.SecretService] the keychain store depends
// on. It exists so the store can be unit tested against a fake implementation
// without a live secret service over dbus — see the fake in the linux tests.
//
// Every method maps to a method on [kc.SecretService]; none expose a
// dbus.BusObject, so a fake never needs to talk to the bus.
type secretService interface {
	Collections(ctx context.Context) ([]dbus.ObjectPath, error)
	ReadAlias(ctx context.Context, alias string) (dbus.ObjectPath, error)
	IsLocked(ctx context.Context, collection dbus.ObjectPath) (bool, error)
	OpenSession(ctx context.Context, mode kc.AuthenticationMode) (*kc.Session, error)
	CloseSession(ctx context.Context, session *kc.Session)
	Unlock(ctx context.Context, items []dbus.ObjectPath) error
	SearchCollection(ctx context.Context, collection dbus.ObjectPath, attributes kc.Attributes) ([]dbus.ObjectPath, error)
	CreateItem(ctx context.Context, collection dbus.ObjectPath, properties map[string]dbus.Variant, secret kc.Secret, replaceBehavior kc.ReplaceBehavior) (dbus.ObjectPath, error)
	DeleteItem(ctx context.Context, item dbus.ObjectPath) error
	GetAttributes(ctx context.Context, item dbus.ObjectPath) (kc.Attributes, error)
	GetSecret(ctx context.Context, item dbus.ObjectPath, session kc.Session) ([]byte, error)
	SetItemSecret(ctx context.Context, item dbus.ObjectPath, secret kc.Secret) error
	SetItemAttributes(ctx context.Context, item dbus.ObjectPath, attributes kc.Attributes) error
	SetItemLabel(ctx context.Context, item dbus.ObjectPath, label string) error
	// Available reports whether the secret service backend is reachable,
	// without activating it or prompting the user. It backs the eager
	// availability check in New (see ensureAvailable).
	Available(ctx context.Context) error
	// Owner returns the unique bus name of the backend process.
	Owner(ctx context.Context) (string, error)
	Close() error
}

// the concrete secret service must satisfy the interface the store depends on.
var _ secretService = (*kc.SecretService)(nil)

// newService dials a fresh secret service bound to ctx (see [kc.NewService] for
// what ctx bounds). It is a package var so tests can substitute a fake;
// production always returns a real [kc.SecretService].
var newService = func(ctx context.Context) (secretService, error) { return kc.NewService(ctx) }

// operationService dials the secret service a store keeps for its operations.
// The connection belongs to the store and serves every caller, so it is dialled
// under [context.Background] and no caller's context bounds it or stays
// referenced by it. A cancelled or expired caller context, for example one
// handed to a best-effort cleanup Delete, does not tear the connection down
// mid-operation or for the operations that follow. This matches the
// macOS/Windows backends, which do not abort an in-flight operation on ctx
// cancellation.
//
// The eager availability probe deliberately does NOT use this: it passes its ctx
// straight to newService so construction stays bounded and cancellable.
func operationService() (secretService, error) {
	return newService(context.Background())
}

// Causes wrapped under the exported [ErrKeychainUnavailable] sentinel. They are
// unexported because no caller branches on the specific cause today; they are
// wrapped (not discarded) so either could be promoted to an exported sentinel
// with zero behavioral change if a caller ever needs to distinguish the two
// failure modes via errors.Is.
var (
	// errSessionBusUnavailable is wrapped when the D-Bus session bus could not
	// be reached (newService returned an error). This is the WSL / headless /
	// DBUS_SESSION_BUS_ADDRESS-unset case where there is no session bus at all,
	// but it also covers a session bus that exists yet cannot be connected to or
	// authenticated against. In every case the Secret Service backend is
	// unreachable, so no keychain operation could succeed.
	errSessionBusUnavailable = errors.New("D-Bus session bus unavailable")

	// errNoSecretServiceOwner is wrapped when the session bus is reachable but
	// no process owns the org.freedesktop.secrets name (no gnome-keyring,
	// kwallet, or other Secret Service daemon is running), detected via
	// NameHasOwner returning false.
	errNoSecretServiceOwner = errors.New("no org.freedesktop.secrets owner on the session bus")
)

// defaultProbeTimeout bounds the availability probe when the caller's context
// carries no deadline of its own, so New stays responsive on a host where the
// backend is unreachable without forcing every caller to set a deadline. A
// caller-supplied deadline always takes precedence.
const defaultProbeTimeout = 2 * time.Second

// ensureAvailable eagerly checks that the secret service backend is reachable,
// so New fails at construction time on a host without a usable keyring (for
// example WSL with no D-Bus session bus, or no gnome-keyring/kwallet running)
// instead of failing on the first operation.
//
// It dials a probe connection through the newService seam, asks the D-Bus
// daemon whether org.freedesktop.secrets has an owner, and closes the
// connection immediately; the connection a store keeps for its operations is
// dialled on first use. The probe is prompt-safe and side-effect-free: it never activates
// the backend (newService does not autolaunch a bus), opens a session, or
// touches any collection or item (see [kc.SecretService.Available]).
//
// ctx bounds the probe's connection handshake and the NameHasOwner round-trip
// and lets the caller cancel it (see [kc.NewService] for the one part that is
// not ctx-aware, the raw socket dial). When ctx carries no deadline, the probe
// is capped by defaultProbeTimeout so New stays responsive; a caller-supplied
// deadline always wins.
//
// Every failure is reported under the exported [ErrKeychainUnavailable]
// sentinel, with a more specific unexported cause wrapped underneath where one
// is known.
func ensureAvailable(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultProbeTimeout)
		defer cancel()
	}

	service, err := newService(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w: %w", ErrKeychainUnavailable, errSessionBusUnavailable, err)
	}
	defer func() { _ = service.Close() }()

	if err := service.Available(ctx); err != nil {
		if errors.Is(err, kc.ErrNoSecretService) {
			return fmt.Errorf("%w: %w", ErrKeychainUnavailable, errNoSecretServiceOwner)
		}
		// Transport failure, cancellation, or deadline talking to the bus
		// daemon: surface it under the public sentinel without claiming a
		// specific cause.
		return fmt.Errorf("%w: %w", ErrKeychainUnavailable, err)
	}
	return nil
}

// getDefaultCollection gets the secret service collection dbus object path.
//
// It prefers the loginKeychainObjectPath, since most users on X11 would have
// this available via PAM, see https://wiki.gnome.org/Projects/GnomeKeyring/Pam.
//
// As a fallback it queries the secret service for the default collection.
// It is possible that the host does not have a collection set up, in that case
// the only option is to error.
func getDefaultCollection(ctx context.Context, service secretService) (dbus.ObjectPath, error) {
	collections, err := service.Collections(ctx)
	if err != nil {
		return "", err
	}
	// choose the 'login' collection if it exists
	if slices.Contains(collections, loginKeychainObjectPath) {
		return loginKeychainObjectPath, nil
	}
	// we need to fallback to the default collection
	defaultKeychainObjectPath, err := service.ReadAlias(ctx, "default")
	if err != nil {
		return "", err
	}

	return resolveDefaultCollection(collections, defaultKeychainObjectPath)
}

// resolveDefaultCollection selects the collection to use given the available
// collections and the object path returned by the 'default' alias lookup.
//
// It is split out from [getDefaultCollection] so the selection logic can be
// unit tested without a live secret service over dbus.
func resolveDefaultCollection(collections []dbus.ObjectPath, aliasPath dbus.ObjectPath) (dbus.ObjectPath, error) {
	// choose the 'login' collection if it exists
	if slices.Contains(collections, loginKeychainObjectPath) {
		return loginKeychainObjectPath, nil
	}

	if !aliasPath.IsValid() {
		return "", errors.New("the default collection object path is invalid")
	}

	// the secret service returns the null path '/' when no collection is
	// assigned to the 'default' alias. This is common on headless hosts where
	// neither the 'login' collection nor a 'default' alias has been set up.
	// The null path is syntactically valid (so IsValid above returns true) but
	// does not point at a real collection, so it must be rejected explicitly.
	if aliasPath == nullObjectPath {
		return "", ErrNoDefaultCollection
	}

	return aliasPath, nil
}

// isCollectionUnlocked verifies if the collection is unlocked.
//
// It returns [ErrCollectionLocked] by default if the collection is locked.
// On any other error, it returns the underlying error instead.
func isCollectionUnlocked(ctx context.Context, collectionPath dbus.ObjectPath, service secretService) error {
	locked, err := service.IsLocked(ctx, collectionPath)
	if err != nil {
		return err
	}
	if !locked {
		return nil
	}
	return ErrCollectionLocked
}

// lockedError wraps cause under [ErrCollectionLocked], naming the collection.
func lockedError(collectionPath dbus.ObjectPath, cause error) error {
	return fmt.Errorf("%w: could not unlock collection %q: %w", ErrCollectionLocked, collectionPath, cause)
}

// ensureCollectionUnlocked unlocks the collection if it is locked. On a
// passwordless keyring the unlock completes silently via the null prompt; on a
// password-protected keyring it opens the backend's unlock prompt.
//
// ctx bounds the prompt wait. It is the caller's operation context, not the
// detached context the store's connection was dialled under: waiting on the
// user is bounded by the caller. A null prompt ignores ctx, so cleanup calls
// with a cancelled ctx still work on passwordless keyrings.
//
// A failed unlock (prompt dismissed, timed out, or ctx expired) wraps
// [ErrCollectionLocked].
func ensureCollectionUnlocked(ctx context.Context, service secretService, collectionPath dbus.ObjectPath) error {
	err := isCollectionUnlocked(ctx, collectionPath, service)
	if err == nil {
		return nil
	}
	if !errors.Is(err, ErrCollectionLocked) {
		return err
	}
	if err := service.Unlock(ctx, []dbus.ObjectPath{collectionPath}); err != nil {
		return lockedError(collectionPath, err)
	}
	return nil
}

// secretServiceIsLockedError is the D-Bus error name the secret service returns
// when a mutating call (e.g. CreateItem) targets a locked collection.
//
// https://specifications.freedesktop.org/secret-service-spec/latest/errors.html
const secretServiceIsLockedError = "org.freedesktop.Secret.Error.IsLocked"

// isLockedDBusError reports whether err is the secret service's "collection is
// locked" D-Bus error. The lock state is matched on the structured D-Bus error
// name rather than the human-readable message so it is stable across backends
// and locales.
func isLockedDBusError(err error) bool {
	var dbusErr dbus.Error
	return errors.As(err, &dbusErr) && dbusErr.Name == secretServiceIsLockedError
}

// Relock retry tuning. An operation that hits a relocked collection is retried
// with exponential backoff: the relock is a brief race that settles on its own,
// and spacing the attempts out avoids hammering the secret service (or, on a
// password-protected keyring, re-issuing Unlock fast enough to spam the user
// with authentication prompts).
//
// relockRetryMaxDelay caps the backoff growth; with the current
// maxRelockRetries the slept delays are 20,40,80,160,320ms (the cap only takes
// effect once maxRelockRetries reaches 6, where the sixth delay would otherwise
// be 640ms).
const (
	maxRelockRetries     = 5
	relockRetryBaseDelay = 20 * time.Millisecond
	relockRetryMaxDelay  = 500 * time.Millisecond
)

// sleepFn is the sleep seam used by the relock backoff so tests can exercise the
// retry loop without real delays. It is a package-level var with no
// synchronisation, so tests that swap it must not run in parallel.
var sleepFn = time.Sleep

// withRelockRetry runs a collection or item operation, retrying it with
// exponential backoff when the secret service rejects it because the
// collection is locked.
//
// A collection can relock underneath an operation: another client may lock
// it, and some backends relock when a client that unlocked it disconnects. The
// relock can land after we have observed the collection as unlocked but before
// the call against the collection runs, so IsLocked cannot guard against it.
// We react to the authoritative signal, the operation's own locked error, by
// unlocking again and retrying.
//
// itemPaths are unlocked alongside collectionPath. The spec allows an item to
// be locked independently of its collection (e.g. KeePassXC's per-item access
// confirmation), so operations that target a known item must pass its path;
// omit it only when none exists yet (CreateItem).
//
// In the common case this is the passwordless auto-unlock path (e.g. the
// PAM-unlocked login keyring), where Unlock returns the null prompt and asks
// the user for nothing. withRelockRetry cannot itself prove the keyring is
// passwordless, so on a password-protected keyring a retry could surface an
// authentication prompt; the bounded retry count and backoff keep that to a
// handful of spaced-out prompts at worst, and a dismissed prompt makes Unlock
// return an error that aborts the loop immediately rather than re-prompting.
//
// ctx bounds each retry's unlock-prompt wait. Unlock failures, and a
// collection still locked after the retries, wrap [ErrCollectionLocked].
func withRelockRetry(ctx context.Context, service secretService, collectionPath dbus.ObjectPath, op func() error, itemPaths ...dbus.ObjectPath) error {
	err := op()
	delay := relockRetryBaseDelay
	unlockPaths := append([]dbus.ObjectPath{collectionPath}, itemPaths...)
	for attempt := 0; attempt < maxRelockRetries && isLockedDBusError(err); attempt++ {
		sleepFn(delay)
		delay = min(delay*2, relockRetryMaxDelay)
		if unlockErr := service.Unlock(ctx, unlockPaths); unlockErr != nil {
			// Surface why the retry stopped while preserving errors.Is on the
			// underlying Unlock error (e.g. a dismissed prompt). The original
			// locked error is intentionally dropped: the failed unlock is the
			// actionable cause once we have decided to stop retrying.
			return lockedError(collectionPath, fmt.Errorf("unlock after relock: %w", unlockErr))
		}
		err = op()
	}
	if isLockedDBusError(err) {
		return lockedError(collectionPath, err)
	}
	return err
}

// idleTimeout is how long a store keeps its connection after its last
// operation.
const idleTimeout = 30 * time.Second

type keychainStore[T secrets.Secret] struct {
	serviceGroup string
	serviceName  string
	factory      secrets.Factory[T]

	conn connHolder
}

// serviceConn is what a store reuses across operations.
type serviceConn struct {
	service    secretService
	session    *kc.Session
	collection dbus.ObjectPath
	// owner is the backend process the session was opened with. A session
	// does not survive its backend.
	owner string
}

// connHolder owns a store's connection and the lock that serializes its use.
// An op passed to with runs under the lock and may run twice, so it makes
// Secret Service calls only; caller-supplied code runs outside it.
type connHolder struct {
	once sync.Once
	// busy holds one token while the connection is in use.
	busy chan struct{}
	conn *serviceConn
	idle *time.Timer
}

// with runs op on the held connection, dialling one if needed. A stale
// connection is dropped and op retried once; an op whose reply was lost is
// not retried, since the service may have applied it.
func (h *connHolder) with(ctx context.Context, op func(c *serviceConn) error) error {
	if err := h.lock(ctx); err != nil {
		return err
	}
	defer h.unlock()
	h.stopIdleLocked()
	defer h.scheduleIdleCloseLocked()
	for redialed := false; ; redialed = true {
		c, err := h.connLocked(ctx)
		if err != nil {
			return err
		}
		err = op(c)
		if !staleConnection(err) {
			return err
		}
		h.closeLocked()
		if redialed || lostReply(err) {
			return err
		}
	}
}

// lock waits for the holder's lock until ctx is done. A free lock is taken
// even when ctx is already done.
func (h *connHolder) lock(ctx context.Context) error {
	if h.tryLock() {
		return nil
	}
	select {
	case h.busy <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *connHolder) tryLock() bool {
	h.once.Do(func() { h.busy = make(chan struct{}, 1) })
	select {
	case h.busy <- struct{}{}:
		return true
	default:
		return false
	}
}

func (h *connHolder) unlock() { <-h.busy }

// connLocked returns the held connection, dialling one if needed. A held
// connection is dropped when the backend process behind it has changed, since
// its session died with that process. A held connection that fell back to the
// default alias resolves it again, because the alias can move.
func (h *connHolder) connLocked(ctx context.Context) (*serviceConn, error) {
	if c := h.conn; c != nil {
		owner, err := c.service.Owner(ctx)
		switch {
		case err != nil && ctx.Err() != nil:
			return nil, err
		case err != nil || owner != c.owner:
			h.closeLocked()
		case c.collection == loginKeychainObjectPath:
			return c, nil
		default:
			collection, err := getDefaultCollection(ctx, c.service)
			if err == nil {
				c.collection = collection
				return c, nil
			}
			if !staleConnection(err) {
				return nil, err
			}
			h.closeLocked()
		}
	}
	service, err := operationService()
	if err != nil {
		return nil, err
	}
	owner, err := service.Owner(ctx)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	collection, err := getDefaultCollection(ctx, service)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	session, err := service.OpenSession(ctx, kc.AuthenticationDHAES)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	h.conn = &serviceConn{service: service, session: session, collection: collection, owner: owner}
	return h.conn, nil
}

// sessionCloseTimeout bounds the wait for the service to close the session
// when a store drops its connection. The wait runs under the store's lock, and
// closing the connection ends the session anyway.
const sessionCloseTimeout = time.Second

func (h *connHolder) closeLocked() {
	if h.conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), sessionCloseTimeout)
	defer cancel()
	h.conn.service.CloseSession(ctx, h.conn.session)
	_ = h.conn.service.Close()
	h.conn = nil
}

func (h *connHolder) stopIdleLocked() {
	if h.idle != nil {
		h.idle.Stop()
		h.idle = nil
	}
}

func (h *connHolder) scheduleIdleCloseLocked() {
	if h.conn == nil {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(idleTimeout, func() {
		_ = h.lock(context.Background())
		defer h.unlock()
		if h.idle != timer {
			return
		}
		h.idle = nil
		h.closeLocked()
	})
	h.idle = timer
}

// staleConnection reports whether err means the connection is no longer
// usable. An error for a missing object is not such an error: backends return
// it for a deleted item too, and connLocked detects a restarted backend.
func staleConnection(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, dbus.ErrClosed) || lostReply(err) {
		return true
	}
	var dbusErr dbus.Error
	if !errors.As(err, &dbusErr) {
		return false
	}
	switch dbusErr.Name {
	case "org.freedesktop.Secret.Error.NoSession",
		"org.freedesktop.DBus.Error.ServiceUnknown",
		"org.freedesktop.DBus.Error.NameHasNoOwner":
		return true
	}
	return false
}

// lostReply reports whether err means the connection broke while a call was
// in flight. dbus.ErrClosed is not such an error: nothing was sent.
func lostReply(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

func (k *keychainStore[T]) Delete(ctx context.Context, id secrets.ID) error {
	return k.conn.with(ctx, func(c *serviceConn) error {
		if err := ensureCollectionUnlocked(ctx, c.service, c.collection); err != nil {
			return err
		}

		attributes := make(map[string]string)
		safelySetMetadata(k.serviceGroup, k.serviceName, attributes)
		safelySetID(id, attributes)

		items, err := c.service.SearchCollection(ctx, c.collection, attributes)
		if err != nil {
			return err
		}

		if len(items) == 0 {
			return nil
		}

		return withRelockRetry(ctx, c.service, c.collection, func() error {
			return c.service.DeleteItem(ctx, items[0])
		}, items[0])
	})
}

func (k *keychainStore[T]) Get(ctx context.Context, id secrets.ID) (secrets.Secret, error) {
	var attributes map[string]string
	var value []byte
	err := k.conn.with(ctx, func(c *serviceConn) error {
		if err := ensureCollectionUnlocked(ctx, c.service, c.collection); err != nil {
			return err
		}

		searchMetadata := make(map[string]string)
		safelySetMetadata(k.serviceGroup, k.serviceName, searchMetadata)
		safelySetID(id, searchMetadata)

		items, err := c.service.SearchCollection(ctx, c.collection, searchMetadata)
		if err != nil {
			return fmt.Errorf("failed to search collection: %w", err)
		}

		if len(items) == 0 {
			return secrets.ErrNotFound
		}

		attributes, err = c.service.GetAttributes(ctx, items[0])
		if err != nil {
			return err
		}

		return withRelockRetry(ctx, c.service, c.collection, func() error {
			var getErr error
			value, getErr = c.service.GetSecret(ctx, items[0], *c.session)
			return getErr
		}, items[0])
	})
	if err != nil {
		return nil, err
	}
	return k.newSecret(ctx, id, attributes, value)
}

type storedItem struct {
	path       dbus.ObjectPath
	id         secrets.ID
	attributes map[string]string
	value      []byte
}

func (k *keychainStore[T]) GetAllMetadata(ctx context.Context) (map[secrets.ID]secrets.Secret, error) {
	var items []storedItem
	err := k.conn.with(ctx, func(c *serviceConn) error {
		if err := ensureCollectionUnlocked(ctx, c.service, c.collection); err != nil {
			return err
		}

		searchMetadata := make(map[string]string)
		safelySetMetadata(k.serviceGroup, k.serviceName, searchMetadata)

		itemPaths, err := c.service.SearchCollection(ctx, c.collection, searchMetadata)
		if err != nil {
			return fmt.Errorf("failed to search collection: %w", err)
		}

		items = make([]storedItem, 0, len(itemPaths))
		for _, itemPath := range itemPaths {
			attributes, err := c.service.GetAttributes(ctx, itemPath)
			if err != nil {
				return err
			}

			attrID, ok := attributes["id"]
			if !ok {
				return errors.New("secret attributes does not contain `id` field")
			}

			secretID, err := secrets.ParseID(attrID)
			if err != nil {
				return err
			}
			items = append(items, storedItem{id: secretID, attributes: attributes})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	credentials := make(map[secrets.ID]secrets.Secret, len(items))
	for _, item := range items {
		safelyCleanMetadata(item.attributes)

		secret := k.factory(ctx, item.id)
		if err := secret.SetMetadata(item.attributes); err != nil {
			return nil, err
		}

		credentials[item.id] = secret
	}
	return credentials, nil
}

func (k *keychainStore[T]) Save(ctx context.Context, id secrets.ID, secret secrets.Secret) error {
	value, err := secret.Marshal()
	if err != nil {
		return err
	}
	defer clear(value)
	if len(value) == 0 {
		return secrets.ErrEmptySecret
	}

	attributes := make(map[string]string)
	maps.Copy(attributes, secret.Metadata())
	safelySetMetadata(k.serviceGroup, k.serviceName, attributes)
	safelySetID(id, attributes)

	return k.conn.with(ctx, func(c *serviceConn) error {
		if err := ensureCollectionUnlocked(ctx, c.service, c.collection); err != nil {
			return err
		}

		sessSecret, err := c.session.NewSecret(value)
		if err != nil {
			return err
		}

		label := k.itemLabel(id.String())

		// Find existing items for this identity by the stable triple only
		// {service:group, service:name, id}, never the volatile metadata, so a
		// changed metadata value can never hide a previously-stored item. This is
		// what makes the in-place update below reliable and stops the duplicate
		// accumulation described in issue #446.
		ident := make(map[string]string)
		safelySetMetadata(k.serviceGroup, k.serviceName, ident)
		safelySetID(id, ident)

		items, err := c.service.SearchCollection(ctx, c.collection, ident)
		if err != nil {
			return err
		}

		// Nothing stored yet: create a fresh item.
		if len(items) == 0 {
			properties := kc.NewSecretProperties(label, attributes)
			return withRelockRetry(ctx, c.service, c.collection, func() error {
				_, createErr := c.service.CreateItem(ctx, c.collection, properties, sessSecret, kc.ReplaceBehaviorReplace)
				return createErr
			})
		}

		// Update the first match in place. Its object path is preserved, so the
		// secret is never momentarily absent and no duplicate is minted. Writing the
		// secret value IS the operation, so only its failure fails Save; refreshing
		// the attributes and label and collapsing any pre-existing duplicates are
		// best-effort (the secret is already stored) and must not flip the result.
		primary := items[0]
		if err := withRelockRetry(ctx, c.service, c.collection, func() error {
			return c.service.SetItemSecret(ctx, primary, sessSecret)
		}, primary); err != nil {
			return err
		}
		_ = c.service.SetItemAttributes(ctx, primary, attributes)
		_ = c.service.SetItemLabel(ctx, primary, label)
		for _, dup := range items[1:] {
			// Best-effort, but still relock-aware: a collection that relocks
			// mid-collapse would otherwise leave the duplicates the whole feature
			// exists to drain (see withRelockRetry and issue #446).
			_ = withRelockRetry(ctx, c.service, c.collection, func() error {
				return c.service.DeleteItem(ctx, dup)
			}, dup)
		}

		return nil
	})
}

func (k *keychainStore[T]) Upsert(ctx context.Context, id secrets.ID, secret secrets.Secret) error {
	return k.Save(ctx, id, secret)
}

// newSecret builds the caller's Secret and zeroes value.
func (k *keychainStore[T]) newSecret(ctx context.Context, id secrets.ID, attributes map[string]string, value []byte) (secrets.Secret, error) {
	defer clear(value)

	safelyCleanMetadata(attributes)

	secret := k.factory(ctx, id)
	if err := secret.SetMetadata(attributes); err != nil {
		return nil, err
	}
	if err := secret.Unmarshal(value); err != nil {
		return nil, err
	}
	return secret, nil
}

// Filter takes the connection once to list and once to read, so pattern runs
// between the two, outside the lock.
//
// An item path is only good for the backend process and collection it was
// listed on: kwalletd5 numbers its items again when it starts. If either
// changed before the read, Filter looks the matched IDs up again, so a value
// is never returned under another item's ID.
func (k *keychainStore[T]) Filter(ctx context.Context, pattern secrets.Pattern) (map[secrets.ID]secrets.Secret, error) {
	var (
		items      []storedItem
		owner      string
		collection dbus.ObjectPath
	)
	err := k.conn.with(ctx, func(c *serviceConn) error {
		var err error
		items, err = k.filterCandidates(ctx, c)
		owner, collection = c.owner, c.collection
		return err
	})
	if err != nil {
		return nil, err
	}

	// filter any secrets we couldn't filter through the keychain API
	items = slices.DeleteFunc(items, func(item storedItem) bool { return !pattern.Match(item.id) })
	if len(items) == 0 {
		return map[secrets.ID]secrets.Secret{}, nil
	}

	defer func() {
		for _, item := range items {
			clear(item.value)
		}
	}()
	err = k.conn.with(ctx, func(c *serviceConn) error {
		if c.owner != owner || c.collection != collection {
			candidates, err := k.filterCandidates(ctx, c)
			if err != nil {
				return err
			}
			matched := make(map[secrets.ID]struct{}, len(items))
			for _, item := range items {
				clear(item.value)
				matched[item.id] = struct{}{}
			}
			items = slices.DeleteFunc(candidates, func(item storedItem) bool {
				_, ok := matched[item.id]
				return !ok
			})
			owner, collection = c.owner, c.collection
		} else if err := ensureCollectionUnlocked(ctx, c.service, c.collection); err != nil {
			// kwalletd5 answers GetSecret on a locked wallet with an empty
			// value, not an error.
			return err
		}
		for i := range items {
			item := &items[i]
			clear(item.value)
			if err := withRelockRetry(ctx, c.service, c.collection, func() error {
				var getErr error
				item.value, getErr = c.service.GetSecret(ctx, item.path, *c.session)
				return getErr
			}, item.path); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	credentials := make(map[secrets.ID]secrets.Secret, len(items))
	for _, item := range items {
		secret, err := k.newSecret(ctx, item.id, item.attributes, item.value)
		if err != nil {
			return nil, err
		}
		credentials[item.id] = secret
	}
	return credentials, nil
}

// filterCandidates lists the store's items on c that carry a valid secret ID.
func (k *keychainStore[T]) filterCandidates(ctx context.Context, c *serviceConn) ([]storedItem, error) {
	if err := ensureCollectionUnlocked(ctx, c.service, c.collection); err != nil {
		return nil, err
	}

	attributes := make(map[string]string)
	// add our pattern to the attributes so we can match against items that
	// also contain these items
	// only concrete types are used
	safelySetMetadata(k.serviceGroup, k.serviceName, attributes)

	itemPaths, err := c.service.SearchCollection(ctx, c.collection, attributes)
	if err != nil {
		return nil, fmt.Errorf("failed to search collection: %w", err)
	}

	items := make([]storedItem, 0, len(itemPaths))
	for _, itemPath := range itemPaths {
		attributes, err := c.service.GetAttributes(ctx, itemPath)
		if err != nil {
			return nil, err
		}

		// it is possible that someone else has stored secrets in the keychain
		// directly without conforming to the secrets.ID format.
		// We shouldn't error here when these values cannot be retrieved or
		// parsed. Instead we just ignore them and proceed.
		// I guess in future we could at least log them somewhere?
		// but for now, let's just continue with the other items in the store.
		attrID, ok := attributes["id"]
		if !ok {
			continue
		}

		secretID, err := secrets.ParseID(attrID)
		if err != nil {
			continue
		}
		items = append(items, storedItem{path: itemPath, id: secretID, attributes: attributes})
	}
	return items, nil
}
