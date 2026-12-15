// Copyright 2026 Docker, Inc.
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

//go:build linux

package keychain

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	dbus "github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/docker/secrets-engine/secrets"
	kc "github.com/docker/secrets-engine/store/keychain/internal/go-keychain/secretservice"
	"github.com/docker/secrets-engine/store/mocks"
)

// fakeService is a pure in-memory [secretService]. It never talks to a real
// secret service over dbus, so tests that drive the store through it are
// deterministic and need no keyring on the host.
//
// It records how many connections were opened and closed so a test can assert
// the store balances every open with a Close. The counters are atomic so the
// fake is safe to share across concurrent operations.
type fakeService struct {
	// items is returned verbatim by SearchCollection; leave empty to drive the
	// "credential not found" path.
	items []dbus.ObjectPath

	// attributes is returned verbatim by GetAttributes. Filter only descends into
	// loadSecret (and therefore the wrapped GetSecret) for items whose attributes
	// carry a parseable "id"; leave nil for paths that do not inspect attributes.
	attributes kc.Attributes

	// recorded write operations, for assertions in the Save tests. Not
	// concurrency-safe: the tests that read them drive a single sequential
	// operation through the fake.
	createCalls    int
	setSecretCalls int
	deleteCalls    int
	getSecretCalls int
	setSecretItems []dbus.ObjectPath
	deletedItems   []dbus.ObjectPath

	// {createItem,setSecret,deleteItem}LockedErrs is how many leading calls of
	// each kind fail with the secret service "collection is locked" D-Bus error
	// before one succeeds, simulating a collection that relocks underneath the
	// store (see withRelockRetry). The error is wrapped exactly as the real
	// service wraps it, so the tests exercise the errors.As-through-wrap path
	// isLockedDBusError depends on. unlockCalls counts the re-unlocks the retry
	// issues; unlockErr, when set, makes Unlock fail (e.g. a dismissed prompt).
	createItemLockedErrs int
	setSecretLockedErrs  int
	deleteItemLockedErrs int
	getSecretLockedErrs  int
	unlockCalls          int
	unlockErr            error

	defaultAlias      dbus.ObjectPath
	collectionsErrs   []error
	createCollections []dbus.ObjectPath

	// locked is returned by IsLocked.
	locked bool

	lastUnlockPaths []dbus.ObjectPath

	calls          []string
	searchErrs     []error
	closedSessions int

	closeSessionHangs bool

	owner     string
	ownerErrs []error

	deleteLostReply error
	recreated       []dbus.ObjectPath

	// availableErr, when set, is returned by Available so a test can drive the
	// eager-probe failure paths in New. The zero value (nil) reports the backend
	// as available, so every existing test that constructs a store via
	// setupKeychain keeps passing. availableCalls counts how many times the
	// eager probe invoked Available.
	availableErr   error
	availableCalls int

	// availableCtxDeadline / availableCtxHasDeadline record the deadline of the
	// context the eager probe passed to Available, so a test can assert New's
	// default-timeout behavior: a bounded probe when the caller sets no deadline,
	// and the caller's own deadline preserved when they do.
	availableCtxDeadline    time.Time
	availableCtxHasDeadline bool

	opened atomic.Int64
	closed atomic.Int64
}

// lockedErr mirrors how the real SecretService wraps a locked-collection D-Bus
// error (see secretservice.go), so isLockedDBusError must unwrap to detect it.
func lockedErr(op string) error {
	return fmt.Errorf("failed to %s: %w", op, dbus.Error{Name: secretServiceIsLockedError})
}

func (f *fakeService) Collections(context.Context) ([]dbus.ObjectPath, error) {
	f.calls = append(f.calls, "Collections")
	if len(f.collectionsErrs) > 0 {
		err := f.collectionsErrs[0]
		f.collectionsErrs = f.collectionsErrs[1:]
		return nil, err
	}
	if f.defaultAlias != "" {
		return []dbus.ObjectPath{f.defaultAlias}, nil
	}
	return []dbus.ObjectPath{loginKeychainObjectPath}, nil
}

func (f *fakeService) ReadAlias(context.Context, string) (dbus.ObjectPath, error) {
	if f.defaultAlias != "" {
		return f.defaultAlias, nil
	}
	return loginKeychainObjectPath, nil
}

func (f *fakeService) IsLocked(context.Context, dbus.ObjectPath) (bool, error) {
	return f.locked, nil
}

func (f *fakeService) OpenSession(context.Context, kc.AuthenticationMode) (*kc.Session, error) {
	f.calls = append(f.calls, "OpenSession")
	// plain mode so Session.NewSecret works without a negotiated AES key, which
	// lets the Save path run end-to-end against the fake.
	return &kc.Session{Mode: kc.AuthenticationInsecurePlain}, nil
}

func (f *fakeService) CloseSession(ctx context.Context, _ *kc.Session) {
	f.closedSessions++
	if f.closeSessionHangs {
		<-ctx.Done()
	}
}

func (f *fakeService) Unlock(_ context.Context, items []dbus.ObjectPath) error {
	f.unlockCalls++
	f.lastUnlockPaths = items
	return f.unlockErr
}

func (f *fakeService) SearchCollection(context.Context, dbus.ObjectPath, kc.Attributes) ([]dbus.ObjectPath, error) {
	if len(f.searchErrs) > 0 {
		err := f.searchErrs[0]
		f.searchErrs = f.searchErrs[1:]
		return nil, err
	}
	return f.items, nil
}

func (f *fakeService) CreateItem(_ context.Context, collection dbus.ObjectPath, _ map[string]dbus.Variant, _ kc.Secret, _ kc.ReplaceBehavior) (dbus.ObjectPath, error) {
	f.createCalls++
	f.createCollections = append(f.createCollections, collection)
	if f.createCalls <= f.createItemLockedErrs {
		return "", lockedErr("create item")
	}
	return "/created", nil
}

func (f *fakeService) DeleteItem(_ context.Context, item dbus.ObjectPath) error {
	f.deleteCalls++
	if f.deleteCalls <= f.deleteItemLockedErrs {
		return lockedErr("delete item")
	}
	f.deletedItems = append(f.deletedItems, item)
	if err := f.deleteLostReply; err != nil {
		f.deleteLostReply = nil
		f.items = f.recreated
		return fmt.Errorf("failed to delete item: %w", err)
	}
	return nil
}

func (f *fakeService) GetAttributes(context.Context, dbus.ObjectPath) (kc.Attributes, error) {
	return maps.Clone(f.attributes), nil
}

func (f *fakeService) GetSecret(context.Context, dbus.ObjectPath, kc.Session) ([]byte, error) {
	f.getSecretCalls++
	if f.getSecretCalls <= f.getSecretLockedErrs {
		return nil, lockedErr("get secret")
	}
	// A value MockCredential.Unmarshal can parse ("username:password"), so the
	// Get/Filter read path completes once the simulated relock clears.
	return []byte("bob:bob-password"), nil
}

func (f *fakeService) SetItemSecret(_ context.Context, item dbus.ObjectPath, _ kc.Secret) error {
	f.setSecretCalls++
	if f.setSecretCalls <= f.setSecretLockedErrs {
		return lockedErr("set item secret")
	}
	f.setSecretItems = append(f.setSecretItems, item)
	return nil
}

func (f *fakeService) SetItemAttributes(context.Context, dbus.ObjectPath, kc.Attributes) error {
	return nil
}

func (f *fakeService) SetItemLabel(context.Context, dbus.ObjectPath, string) error {
	return nil
}

func (f *fakeService) Available(ctx context.Context) error {
	f.availableCalls++
	f.availableCtxDeadline, f.availableCtxHasDeadline = ctx.Deadline()
	// Honor the caller's context so tests can assert it flows through New into
	// the probe. A live SecretService.Available surfaces ctx cancellation the
	// same way (via the CallWithContext round-trip).
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.availableErr
}

func (f *fakeService) Owner(context.Context) (string, error) {
	if len(f.ownerErrs) > 0 {
		err := f.ownerErrs[0]
		f.ownerErrs = f.ownerErrs[1:]
		return "", err
	}
	return f.owner, nil
}

func (f *fakeService) Close() error {
	f.closed.Add(1)
	return nil
}

// withFakeService swaps the package newService seam for one that hands out the
// given fake (counting each open) and restores the original on cleanup.
func withFakeService(t *testing.T, fake *fakeService) {
	t.Helper()
	orig := newService
	t.Cleanup(func() { newService = orig })
	newService = func(context.Context, time.Time) (secretService, error) {
		fake.opened.Add(1)
		return fake, nil
	}
}

// stubRelockSleep replaces the relock backoff sleep with a no-op so retry tests
// run without real delays, restoring it on cleanup. It mutates the package-level
// sleepFn var, so tests using it must not run in parallel.
func stubRelockSleep(t *testing.T) {
	t.Helper()
	orig := sleepFn
	t.Cleanup(func() { sleepFn = orig })
	sleepFn = func(time.Duration) {}
}

// TestKeychainGetNotFound exercises the full Get path against the fake — open,
// resolve collection, search — and asserts an empty search maps to
// ErrNotFound, all without a live keyring.
func TestKeychainGetNotFound(t *testing.T) {
	fake := &fakeService{} // no items -> not found
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	_, err := ks.Get(t.Context(), secrets.MustParseID("com.test.test/test/missing"))
	assert.ErrorIs(t, err, secrets.ErrNotFound)
}

// TestKeychainGetAllMetadataEmpty is a regression test for `docker pass ls`
// against an empty keychain: listing all is a valid empty result, not a miss,
// so GetAllMetadata must return an empty (non-nil) map with a nil error rather
// than ErrNotFound. This keeps the Linux backend consistent with
// macOS and Windows, where `ls` on an empty store exits 0.
func TestKeychainGetAllMetadataEmpty(t *testing.T) {
	fake := &fakeService{} // no items -> empty collection
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	results, err := ks.GetAllMetadata(t.Context())
	require.NoError(t, err)
	assert.NotNil(t, results)
	assert.Empty(t, results)
}

func probeReset(t *testing.T, fake *fakeService) {
	t.Helper()
	require.Equal(t, int64(1), fake.opened.Load(), "the eager probe must dial exactly one connection")
	require.Equal(t, fake.opened.Load(), fake.closed.Load(), "the eager probe must close its own connection")
	fake.opened.Store(0)
	fake.closed.Store(0)
}

func TestKeychainReusesOneConnection(t *testing.T) {
	fake := &fakeService{} // no items -> Get returns ErrNotFound
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	probeReset(t, fake)
	missing := secrets.MustParseID("com.test.test/test/missing")

	const iterations = 30
	for range iterations {
		_, err := ks.Get(t.Context(), missing)
		require.ErrorIs(t, err, secrets.ErrNotFound)
	}
	_, err := ks.GetAllMetadata(t.Context())
	require.NoError(t, err)

	assert.Equal(t, int64(1), fake.opened.Load(), "every operation must share the first connection")
	assert.Equal(t, int64(0), fake.closed.Load())
	assert.Equal(t, []string{"Collections", "OpenSession"}, fake.calls, "one session, opened once")
}

func TestKeychainRedialsWhenBackendRestarts(t *testing.T) {
	fake := &fakeService{owner: ":1.10"}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	probeReset(t, fake)
	creds := &mocks.MockCredential{Username: "bob", Password: "bob-password"}

	require.NoError(t, ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/bob"), creds))
	require.NoError(t, ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/alice"), creds))
	require.Equal(t, int64(1), fake.opened.Load(), "the same backend keeps the connection")

	fake.owner = ":1.11"
	require.NoError(t, ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/carol"), creds))
	assert.Equal(t, int64(2), fake.opened.Load(), "a new backend process needs a new session")
	assert.Equal(t, int64(1), fake.closed.Load(), "the old connection must be closed")
}

func TestKeychainRedialsWhenBackendIsGone(t *testing.T) {
	fake := &fakeService{owner: ":1.10"}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	probeReset(t, fake)
	missing := secrets.MustParseID("com.test.test/test/missing")

	_, err := ks.Get(t.Context(), missing)
	require.ErrorIs(t, err, secrets.ErrNotFound)

	noOwner := dbus.Error{Name: "org.freedesktop.DBus.Error.NameHasNoOwner"}
	fake.ownerErrs = []error{noOwner, noOwner}
	_, err = ks.Get(t.Context(), missing)
	var dbusErr dbus.Error
	require.ErrorAs(t, err, &dbusErr)
	assert.Equal(t, noOwner.Name, dbusErr.Name)
	assert.Equal(t, fake.opened.Load(), fake.closed.Load(), "no connection is kept without a backend")

	_, err = ks.Get(t.Context(), missing)
	require.ErrorIs(t, err, secrets.ErrNotFound, "the store recovers once the backend is back")
}

func TestKeychainKeepsConnectionWhenCallerGaveUp(t *testing.T) {
	fake := &fakeService{owner: ":1.10"}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	probeReset(t, fake)
	missing := secrets.MustParseID("com.test.test/test/missing")

	_, err := ks.Get(t.Context(), missing)
	require.ErrorIs(t, err, secrets.ErrNotFound)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fake.ownerErrs = []error{context.Canceled}
	_, err = ks.Get(ctx, missing)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int64(0), fake.closed.Load(), "a cancelled caller must not cost the connection")

	_, err = ks.Get(t.Context(), missing)
	require.ErrorIs(t, err, secrets.ErrNotFound)
	assert.Equal(t, int64(1), fake.opened.Load())
}

func TestKeychainDialsConnectionUnderOwnContext(t *testing.T) {
	type callerKey struct{}
	fake := &fakeService{}
	withFakeService(t, fake)
	ks := setupKeychain(t, nil)

	var dialCtx context.Context
	newService = func(ctx context.Context, _ time.Time) (secretService, error) {
		dialCtx = ctx
		return fake, nil
	}

	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), callerKey{}, "caller"))
	cancel()
	_, err := ks.Get(ctx, secrets.MustParseID("com.test.test/test/missing"))
	require.ErrorIs(t, err, secrets.ErrNotFound, "a cancelled caller ctx must not stop the dial")

	require.NotNil(t, dialCtx)
	require.NoError(t, dialCtx.Err(), "the connection must outlive the caller's ctx")
	assert.Nil(t, dialCtx.Value(callerKey{}), "the connection must not keep the caller's ctx values")
}

func TestKeychainFirstOperationDeadline(t *testing.T) {
	for _, mode := range []string{"live", "cancelled", "expired"} {
		t.Run(mode, func(t *testing.T) {
			fake := &fakeService{}
			withFakeService(t, fake)
			ks := setupKeychain(t, nil)

			deadline := time.Now().Add(time.Minute)
			if mode == "expired" {
				deadline = time.Now().Add(-time.Minute)
			}
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			if mode == "cancelled" {
				cancel()
			}

			var dialCtx context.Context
			var handshakeDeadline time.Time
			newService = func(lifetime context.Context, limit time.Time) (secretService, error) {
				dialCtx, handshakeDeadline = lifetime, limit
				return fake, nil
			}
			_, err := ks.Get(ctx, secrets.MustParseID("com.test.test/test/missing"))
			require.ErrorIs(t, err, secrets.ErrNotFound)
			cancel()
			require.NotNil(t, dialCtx)
			require.Nil(t, dialCtx.Done())
			if mode == "live" {
				require.Equal(t, deadline, handshakeDeadline)
			} else {
				require.True(t, handshakeDeadline.IsZero())
			}
		})
	}
}

func TestKeychainBoundsSessionCloseOnIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fake := &fakeService{closeSessionHangs: true}
		withFakeService(t, fake)

		ks := setupKeychain(t, nil)
		probeReset(t, fake)
		missing := secrets.MustParseID("com.test.test/test/missing")

		_, err := ks.Get(t.Context(), missing)
		require.ErrorIs(t, err, secrets.ErrNotFound)

		time.Sleep(idleTimeout + sessionCloseTimeout/2)
		synctest.Wait()
		assert.Equal(t, 1, fake.closedSessions, "the idle close must have started")
		assert.Equal(t, int64(0), fake.closed.Load(), "the session close has not timed out yet")

		time.Sleep(sessionCloseTimeout / 2)
		synctest.Wait()
		assert.Equal(t, int64(1), fake.closed.Load(), "a hung session close must not keep the connection open")

		_, err = ks.Get(t.Context(), missing)
		require.ErrorIs(t, err, secrets.ErrNotFound)
		assert.Equal(t, int64(2), fake.opened.Load(), "the next operation must dial again")
	})
}

func TestKeychainRedialsStaleConnection(t *testing.T) {
	stale := dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}
	fake := &fakeService{searchErrs: []error{stale}}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	probeReset(t, fake)
	missing := secrets.MustParseID("com.test.test/test/missing")

	_, err := ks.Get(t.Context(), missing)
	require.ErrorIs(t, err, secrets.ErrNotFound, "the retry on a fresh connection must succeed")
	assert.Equal(t, int64(2), fake.opened.Load(), "one redial")
	assert.Equal(t, int64(1), fake.closed.Load(), "the stale connection must be closed")

	fake.searchErrs = []error{stale, stale}
	_, err = ks.Get(t.Context(), missing)
	var dbusErr dbus.Error
	require.ErrorAs(t, err, &dbusErr)
	assert.Equal(t, stale.Name, dbusErr.Name, "a stale error on the fresh connection is returned")
	assert.Equal(t, int64(3), fake.opened.Load(), "only one redial per operation")
	assert.Equal(t, int64(3), fake.closed.Load(), "a connection that failed stale must not stay cached")
}

func TestKeychainDeleteDoesNotReplayLostReply(t *testing.T) {
	fake := &fakeService{
		items:           []dbus.ObjectPath{"/original"},
		deleteLostReply: io.EOF,
		recreated:       []dbus.ObjectPath{"/replacement"},
	}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	probeReset(t, fake)

	err := ks.Delete(t.Context(), secrets.MustParseID("com.test.test/test/bob"))
	require.ErrorIs(t, err, io.EOF, "the outcome is unknown, so the caller must see the error")
	require.Equal(t, []dbus.ObjectPath{"/original"}, fake.deletedItems, "the replacement must survive")
	require.Equal(t, int64(1), fake.closed.Load(), "the broken connection must still be dropped")
}

func TestKeychainClosesIdleConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fake := &fakeService{}
		withFakeService(t, fake)

		ks := setupKeychain(t, nil)
		probeReset(t, fake)
		missing := secrets.MustParseID("com.test.test/test/missing")

		_, err := ks.Get(t.Context(), missing)
		require.ErrorIs(t, err, secrets.ErrNotFound)
		time.Sleep(idleTimeout / 2)
		synctest.Wait()
		assert.Equal(t, int64(0), fake.closed.Load(), "an operation within the idle period keeps the connection")

		_, err = ks.Get(t.Context(), missing)
		require.ErrorIs(t, err, secrets.ErrNotFound)
		time.Sleep(idleTimeout / 2)
		synctest.Wait()
		assert.Equal(t, int64(0), fake.closed.Load(), "the second operation must rearm the idle timer")

		time.Sleep(idleTimeout / 2)
		synctest.Wait()
		assert.Equal(t, int64(1), fake.closed.Load(), "the idle connection must be closed")
		assert.Equal(t, 1, fake.closedSessions)

		_, err = ks.Get(t.Context(), missing)
		require.ErrorIs(t, err, secrets.ErrNotFound)
		assert.Equal(t, int64(2), fake.opened.Load(), "the next operation must dial again")
	})
}

type reentrantPattern struct {
	secrets.Pattern
	reenter func()
}

func (p reentrantPattern) Match(id secrets.ID) bool {
	p.reenter()
	return p.Pattern.Match(id)
}

type reentrantSecret struct {
	*mocks.MockCredential
	reenter func()
}

func (s reentrantSecret) Metadata() map[string]string {
	s.reenter()
	return s.MockCredential.Metadata()
}

func (s reentrantSecret) SetMetadata(attributes map[string]string) error {
	s.reenter()
	return s.MockCredential.SetMetadata(attributes)
}

func (s reentrantSecret) Unmarshal(data []byte) error {
	s.reenter()
	return s.MockCredential.Unmarshal(data)
}

func TestKeychainCallbacksMayReenterStore(t *testing.T) {
	id := secrets.MustParseID("com.test.test/test/bob")
	ops := map[string]func(ks secrets.Store, reenter func()) error{
		"get": func(ks secrets.Store, _ func()) error {
			_, err := ks.Get(t.Context(), id)
			return err
		},
		"get all metadata": func(ks secrets.Store, _ func()) error {
			_, err := ks.GetAllMetadata(t.Context())
			return err
		},
		"filter": func(ks secrets.Store, reenter func()) error {
			_, err := ks.Filter(t.Context(), reentrantPattern{secrets.MustParsePattern("**"), reenter})
			return err
		},
		"save": func(ks secrets.Store, reenter func()) error {
			return ks.Save(t.Context(), id, reentrantSecret{&mocks.MockCredential{Username: "bob", Password: "bob-password"}, reenter})
		},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			fake := &fakeService{
				items:      []dbus.ObjectPath{"/org/freedesktop/secrets/collection/login/1"},
				attributes: kc.Attributes{"id": id.String()},
			}
			withFakeService(t, fake)

			var ks secrets.Store
			var callbacks, lockHeld int
			reenter := func() {
				callbacks++
				h := &ks.(*keychainStore[secrets.Secret]).conn
				if !h.tryLock() {
					lockHeld++
					return
				}
				h.unlock()
				require.NoError(t, ks.Delete(t.Context(), id))
			}
			ks = setupKeychain(t, func(context.Context, secrets.ID) secrets.Secret {
				reenter()
				return reentrantSecret{&mocks.MockCredential{}, reenter}
			})

			require.NoError(t, op(ks, reenter))
			require.Positive(t, callbacks, "the operation must run caller code")
			require.Zero(t, lockHeld, "caller code ran while the store held its connection lock")
			require.Equal(t, callbacks, fake.deleteCalls, "every callback must complete its re-entrant Delete")
		})
	}
}

type eofSecret struct{ mocks.MockCredential }

func (*eofSecret) Unmarshal([]byte) error { return io.EOF }

func TestKeychainDecodeErrorIsNotStaleConnection(t *testing.T) {
	id := secrets.MustParseID("com.test.test/test/bob")
	ops := map[string]func(secrets.Store) error{
		"get": func(ks secrets.Store) error {
			_, err := ks.Get(t.Context(), id)
			return err
		},
		"filter": func(ks secrets.Store) error {
			_, err := ks.Filter(t.Context(), secrets.MustParsePattern("**"))
			return err
		},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			fake := &fakeService{
				items:      []dbus.ObjectPath{"/org/freedesktop/secrets/collection/login/1"},
				attributes: kc.Attributes{"id": id.String()},
			}
			withFakeService(t, fake)

			ks := setupKeychain(t, func(context.Context, secrets.ID) secrets.Secret { return &eofSecret{} })
			probeReset(t, fake)

			require.ErrorIs(t, op(ks), io.EOF)
			require.Equal(t, 1, fake.getSecretCalls, "a decode error must not trigger a second backend read")
			require.Equal(t, int64(1), fake.opened.Load(), "a decode error must not trigger a redial")
			require.Zero(t, fake.closed.Load(), "a decode error must not drop the connection")
		})
	}
}

func TestKeychainFollowsMovedDefaultAlias(t *testing.T) {
	fake := &fakeService{defaultAlias: "/old"}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	probeReset(t, fake)
	id := secrets.MustParseID("com.test.test/test/bob")
	creds := &mocks.MockCredential{Username: "bob", Password: "bob-password"}

	require.NoError(t, ks.Save(t.Context(), id, creds))
	fake.defaultAlias = "/new"
	require.NoError(t, ks.Save(t.Context(), id, creds))

	require.Equal(t, []dbus.ObjectPath{"/old", "/new"}, fake.createCollections)
	require.Equal(t, int64(1), fake.opened.Load(), "following the alias must keep the connection")
	require.Zero(t, fake.closedSessions)
}

func TestKeychainRedialsWhenAliasLookupIsStale(t *testing.T) {
	fake := &fakeService{defaultAlias: "/old"}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	probeReset(t, fake)
	id := secrets.MustParseID("com.test.test/test/bob")
	creds := &mocks.MockCredential{Username: "bob", Password: "bob-password"}

	require.NoError(t, ks.Save(t.Context(), id, creds))
	fake.collectionsErrs = []error{dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}}
	require.NoError(t, ks.Save(t.Context(), id, creds))

	require.Equal(t, int64(2), fake.opened.Load(), "one redial")
	require.Equal(t, int64(1), fake.closed.Load(), "the stale connection must be closed")
}

// TestKeychainSaveCreatesWhenAbsent asserts Save mints a new item only when the
// identity has no existing item, and performs no in-place update or cleanup.
func TestKeychainSaveCreatesWhenAbsent(t *testing.T) {
	fake := &fakeService{} // no items -> create path
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	id := secrets.MustParseID("com.test.test/test/new-user")
	creds := &mocks.MockCredential{Username: "alice", Password: "alice-password"}

	require.NoError(t, ks.Save(t.Context(), id, creds))

	assert.Equal(t, 1, fake.createCalls, "must CreateItem when no existing item")
	assert.Empty(t, fake.setSecretItems, "no in-place update when creating")
	assert.Empty(t, fake.deletedItems, "nothing to collapse")
}

func TestKeychainSaveRejectsEmptySecret(t *testing.T) {
	fake := &fakeService{}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	fake.opened.Store(0)
	id := secrets.MustParseID("com.test.test/test/empty")

	require.ErrorIs(t, ks.Save(t.Context(), id, &emptySecret{}), secrets.ErrEmptySecret)
	require.ErrorIs(t, ks.Upsert(t.Context(), id, &emptySecret{value: []byte{}}), secrets.ErrEmptySecret)

	assert.Zero(t, fake.opened.Load(), "must not connect to the secret service")
	assert.Zero(t, fake.createCalls)
	assert.Zero(t, fake.setSecretCalls)
}

// TestKeychainSaveCollapsesDuplicatesInPlace is the issue #446 regression test:
// when several items already share one stable identity (the accumulated
// duplicates), Save must update the first match in place — never minting a new
// item — and drain the remaining duplicates, leaving exactly one.
func TestKeychainSaveCollapsesDuplicatesInPlace(t *testing.T) {
	fake := &fakeService{
		items: []dbus.ObjectPath{"/item/a", "/item/b", "/item/c"},
	}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	id := secrets.MustParseID("com.test.test/test/bob")
	creds := &mocks.MockCredential{Username: "bob", Password: "bob-password"}

	require.NoError(t, ks.Save(t.Context(), id, creds))

	assert.Zero(t, fake.createCalls, "must not CreateItem when an item already exists")
	assert.Equal(t, []dbus.ObjectPath{"/item/a"}, fake.setSecretItems,
		"secret must be rewritten on the first match in place")
	assert.ElementsMatch(t, []dbus.ObjectPath{"/item/b", "/item/c"}, fake.deletedItems,
		"the remaining duplicates must be collapsed, leaving only the first match")
}

// TestKeychainSaveRetriesWhenCreateRelocks covers the create path: gnome-keyring
// can relock the collection between the unlock and the CreateItem, so a fresh
// Save must react to the locked error by unlocking and retrying rather than
// failing.
func TestKeychainSaveRetriesWhenCreateRelocks(t *testing.T) {
	stubRelockSleep(t)
	fake := &fakeService{} // no items -> create path
	fake.createItemLockedErrs = 2
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	require.NoError(t, ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/bob"),
		&mocks.MockCredential{Username: "bob", Password: "bob-password"}))

	assert.Equal(t, 3, fake.createCalls, "two locked failures then one success")
	assert.Equal(t, 2, fake.unlockCalls, "exactly one Unlock per relock retry")
}

// TestKeychainSaveRetriesWhenSetSecretRelocks covers the in-place update path:
// the SetItemSecret that rewrites the surviving item must survive a relock.
func TestKeychainSaveRetriesWhenSetSecretRelocks(t *testing.T) {
	stubRelockSleep(t)
	fake := &fakeService{items: []dbus.ObjectPath{"/item/a"}}
	fake.setSecretLockedErrs = 2
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	require.NoError(t, ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/bob"),
		&mocks.MockCredential{Username: "bob", Password: "bob-password"}))

	assert.Equal(t, []dbus.ObjectPath{"/item/a"}, fake.setSecretItems,
		"the secret must be written in place once the relock clears")
	assert.Equal(t, 2, fake.unlockCalls, "exactly one Unlock per relock retry")
	assert.Contains(t, fake.lastUnlockPaths, dbus.ObjectPath("/item/a"),
		"the retry must unlock the item itself, not only its collection")
}

// TestKeychainSaveCollapseRetriesWhenDeleteRelocks is the unit-level counterpart
// of the real-keyring backlog test: collapsing a duplicate must drain it even if
// the collection relocks mid-delete. The collapse delete is best-effort, but a
// silently swallowed locked error would leave the duplicate behind — the exact
// #446 symptom — so it is still relock-aware.
func TestKeychainSaveCollapseRetriesWhenDeleteRelocks(t *testing.T) {
	stubRelockSleep(t)
	fake := &fakeService{items: []dbus.ObjectPath{"/item/a", "/item/b"}}
	fake.deleteItemLockedErrs = 2
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	require.NoError(t, ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/bob"),
		&mocks.MockCredential{Username: "bob", Password: "bob-password"}))

	assert.Equal(t, []dbus.ObjectPath{"/item/b"}, fake.deletedItems,
		"the duplicate must be collapsed once the relock clears")
	assert.Equal(t, 3, fake.deleteCalls, "two locked failures then one success")
	assert.Equal(t, 2, fake.unlockCalls, "exactly one Unlock per relock retry")
	assert.Contains(t, fake.lastUnlockPaths, dbus.ObjectPath("/item/b"),
		"the retry must unlock the duplicate item itself, not only its collection")
}

// TestKeychainSaveStopsRetryingAfterMaxRelocks asserts the retry is bounded: a
// persistently locked collection surfaces the locked error to the caller instead
// of looping forever.
func TestKeychainSaveStopsRetryingAfterMaxRelocks(t *testing.T) {
	stubRelockSleep(t)
	fake := &fakeService{}              // no items -> create path
	fake.createItemLockedErrs = 1 << 30 // never recovers
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	err := ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/bob"),
		&mocks.MockCredential{Username: "bob", Password: "bob-password"})
	require.Error(t, err)
	assert.True(t, isLockedDBusError(err), "the persistent locked error must reach the caller")
	assert.ErrorIs(t, err, ErrCollectionLocked,
		"a collection still locked after the bounded retries must be detectable via the exported sentinel")
	assert.Equal(t, maxRelockRetries+1, fake.createCalls, "initial attempt plus the bounded retries")
}

func TestKeychainReadsCollectionsBeforeOpeningSession(t *testing.T) {
	id := secrets.MustParseID("com.test.test/test/bob")
	creds := &mocks.MockCredential{Username: "bob", Password: "bob-password"}
	ops := map[string]func(secrets.Store){
		"get":              func(ks secrets.Store) { _, _ = ks.Get(t.Context(), id) },
		"save":             func(ks secrets.Store) { _ = ks.Save(t.Context(), id, creds) },
		"delete":           func(ks secrets.Store) { _ = ks.Delete(t.Context(), id) },
		"get all metadata": func(ks secrets.Store) { _, _ = ks.GetAllMetadata(t.Context()) },
		"filter":           func(ks secrets.Store) { _, _ = ks.Filter(t.Context(), secrets.MustParsePattern("**")) },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			fake := &fakeService{}
			withFakeService(t, fake)

			op(setupKeychain(t, nil))
			assert.Equal(t, []string{"Collections", "OpenSession"}, fake.calls)
		})
	}
}

func TestKeychainLockedCollectionSurfacesErrCollectionLocked(t *testing.T) {
	ops := map[string]func(secrets.Store) error{
		"get": func(ks secrets.Store) error {
			_, err := ks.Get(t.Context(), secrets.MustParseID("com.test.test/test/bob"))
			return err
		},
		"save": func(ks secrets.Store) error {
			return ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/bob"),
				&mocks.MockCredential{Username: "bob", Password: "bob-password"})
		},
		"delete": func(ks secrets.Store) error {
			return ks.Delete(t.Context(), secrets.MustParseID("com.test.test/test/bob"))
		},
		"get all metadata": func(ks secrets.Store) error {
			_, err := ks.GetAllMetadata(t.Context())
			return err
		},
		"filter": func(ks secrets.Store) error {
			_, err := ks.Filter(t.Context(), secrets.MustParsePattern("**"))
			return err
		},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			fake := &fakeService{locked: true}
			fake.unlockErr = errors.New("failed to prompt: prompt dismissed")
			withFakeService(t, fake)

			err := op(setupKeychain(t, nil))
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrCollectionLocked)
			assert.ErrorContains(t, err, string(loginKeychainObjectPath),
				"the error must name the locked collection")
			assert.ErrorContains(t, err, "prompt dismissed",
				"the unlock failure cause must be preserved")
			assert.Equal(t, 1, fake.unlockCalls, "exactly one unlock attempt before failing fast")
		})
	}
}

func TestKeychainLockedCollectionUnlocksAndProceeds(t *testing.T) {
	fake := &fakeService{
		locked: true,
		items:  []dbus.ObjectPath{"/org/freedesktop/secrets/collection/login/1"},
	}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	secret, err := ks.Get(t.Context(), secrets.MustParseID("com.test.test/test/bob"))
	require.NoError(t, err)
	require.NotNil(t, secret)
	assert.Equal(t, 1, fake.unlockCalls, "the locked collection must be unlocked before the read")
}

func TestKeychainRelockRetryUnlockFailureWrapsErrCollectionLocked(t *testing.T) {
	stubRelockSleep(t)
	fake := &fakeService{items: []dbus.ObjectPath{"/item/a"}}
	fake.setSecretLockedErrs = 1 << 30 // never recovers
	fake.unlockErr = errors.New("failed to prompt: prompt dismissed")
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	err := ks.Save(t.Context(), secrets.MustParseID("com.test.test/test/bob"),
		&mocks.MockCredential{Username: "bob", Password: "bob-password"})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCollectionLocked)
	assert.ErrorContains(t, err, "unlock after relock")
	assert.Equal(t, 1, fake.unlockCalls, "a failed unlock must abort the retry loop immediately")
}

// TestKeychainGetRetriesWhenCollectionRelocks covers the read path: GetSecret can
// hit org.freedesktop.Secret.Error.IsLocked if the collection relocks between the
// unlock and the read, so Get wraps it in withRelockRetry too.
func TestKeychainGetRetriesWhenCollectionRelocks(t *testing.T) {
	stubRelockSleep(t)
	fake := &fakeService{items: []dbus.ObjectPath{"/org/freedesktop/secrets/collection/login/1"}}
	fake.getSecretLockedErrs = 2
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	secret, err := ks.Get(t.Context(), secrets.MustParseID("com.test.test/test/bob"))
	require.NoError(t, err)
	require.NotNil(t, secret)

	assert.Equal(t, 3, fake.getSecretCalls, "two locked failures then one success")
	assert.Equal(t, 2, fake.unlockCalls, "exactly one Unlock per relock retry")
	assert.Contains(t, fake.lastUnlockPaths, dbus.ObjectPath("/org/freedesktop/secrets/collection/login/1"),
		"the retry must unlock the item itself, not only its collection")
}

// TestKeychainFilterRetriesWhenCollectionRelocks covers the read path reached
// through Filter, which loads each matched secret via loadSecret. That GetSecret
// is wrapped in withRelockRetry too, so a collection that relocks mid-read must be
// unlocked and retried rather than failing the whole Filter.
func TestKeychainFilterRetriesWhenCollectionRelocks(t *testing.T) {
	stubRelockSleep(t)
	fake := &fakeService{
		items: []dbus.ObjectPath{"/org/freedesktop/secrets/collection/login/1"},
		// Filter only descends into loadSecret for items whose attributes carry a
		// parseable id; without it the item is skipped and GetSecret never runs.
		attributes: kc.Attributes{"id": "com.test.test/test/bob"},
	}
	fake.getSecretLockedErrs = 2
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	creds, err := ks.Filter(t.Context(), secrets.MustParsePattern("**"))
	require.NoError(t, err)
	require.Len(t, creds, 1)

	assert.Equal(t, 3, fake.getSecretCalls, "two locked failures then one success")
	assert.Equal(t, 2, fake.unlockCalls, "exactly one Unlock per relock retry")
}

func TestKeychainFilterEmpty(t *testing.T) {
	fake := &fakeService{} // no items -> empty search
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	creds, err := ks.Filter(t.Context(), secrets.MustParsePattern("**"))
	require.NoError(t, err)
	assert.NotNil(t, creds)
	assert.Empty(t, creds)
}

func TestKeychainFilterNoMatch(t *testing.T) {
	fake := &fakeService{
		items:      []dbus.ObjectPath{"/org/freedesktop/secrets/collection/login/1"},
		attributes: kc.Attributes{"id": "com.test.test/test/bob"},
	}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	creds, err := ks.Filter(t.Context(), secrets.MustParsePattern("com.test.test/test/alice"))
	require.NoError(t, err)
	assert.NotNil(t, creds)
	assert.Empty(t, creds)
	assert.Equal(t, 0, fake.getSecretCalls, "non-matching item must not be loaded")
}

func TestKeychainFilterNoMatchTakesConnectionOnce(t *testing.T) {
	fake := &fakeService{
		defaultAlias: "/org/freedesktop/secrets/collection/other",
		items:        []dbus.ObjectPath{"/org/freedesktop/secrets/collection/other/1"},
		attributes:   kc.Attributes{"id": "com.test.test/test/bob"},
	}
	withFakeService(t, fake)

	ks := setupKeychain(t, nil)
	creds, err := ks.Filter(t.Context(), secrets.MustParsePattern("com.test.test/test/alice"))
	require.NoError(t, err)
	assert.Empty(t, creds)

	resolved := 0
	for _, call := range fake.calls {
		if call == "Collections" {
			resolved++
		}
	}
	assert.Equal(t, 1, resolved, "nothing to read, so the connection is not taken a second time")
}

// The real-keychain dedup tests use their own service group/name so their items
// are namespace-isolated from TestKeychain (which shares com.test.test/test).
// GetAllMetadata/Filter search by {service:group, service:name}, so a leaked
// dedup item can never show up in — and break — the shared suite.
const (
	dedupServiceGroup = "com.test.dedup"
	dedupServiceName  = "dedup"
)

// ensureUnlocked unlocks the collection and waits until the daemon actually
// reports it unlocked. The freedesktop Unlock call can return before the
// collection is fully unlocked, so a CreateItem/DeleteItem issued immediately
// after can still fail with "locked collection" — polling IsLocked closes that
// race. (The store's own Save/Get/Delete avoid it only because the collection
// stays unlocked once any earlier operation has unlocked it.)
func ensureUnlocked(t *testing.T, svc *kc.SecretService, collection dbus.ObjectPath) {
	t.Helper()
	require.NoError(t, svc.Unlock(context.Background(), []dbus.ObjectPath{collection}))
	require.Eventually(t, func() bool {
		locked, err := svc.IsLocked(context.Background(), collection)
		return err == nil && !locked
	}, 5*time.Second, 100*time.Millisecond, "collection did not unlock")
}

// searchRealItems queries a live Secret Service for every item sharing id's
// stable identity triple {service:group, service:name, id}. The store API keys
// results by ID and so would collapse duplicates into one logical entry —
// counting the physical items requires going under it, straight to the daemon.
//
// It opens its own short-lived connection (mirroring how the store dials a fresh
// connection per operation) so it observes exactly what an independent client
// would see. Object paths it returns stay valid after the connection closes.
//
// It returns its error rather than failing the test so it is safe to call from a
// [require.Eventually] condition, which runs on a separate goroutine where the
// require.* helpers must not be used.
func searchRealItems(serviceGroup, serviceName string, id secrets.ID) ([]dbus.ObjectPath, error) {
	svc, err := kc.NewService(context.Background())
	if err != nil {
		return nil, err
	}
	defer func() { _ = svc.Close() }()

	collection, err := getDefaultCollection(context.Background(), svc)
	if err != nil {
		return nil, err
	}

	attrs := map[string]string{}
	safelySetMetadata(serviceGroup, serviceName, attrs)
	safelySetID(id, attrs)

	return svc.SearchCollection(context.Background(), collection, attrs)
}

// findRealItems is the test-goroutine wrapper around [searchRealItems] that fails
// the test on error.
func findRealItems(t *testing.T, serviceGroup, serviceName string, id secrets.ID) []dbus.ObjectPath {
	t.Helper()
	items, err := searchRealItems(serviceGroup, serviceName, id)
	require.NoError(t, err)
	return items
}

// requireItemCount polls the live Secret Service until exactly want items remain
// for id, failing after a short timeout. Polling absorbs any lag between the
// store deleting duplicates and an independent connection observing it; on
// timeout EventuallyWithT reports the last observed count (and any search
// error), so a genuine failure to converge is still caught and diagnosable.
func requireItemCount(t *testing.T, serviceGroup, serviceName string, id secrets.ID, want int, msg string) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		items, err := searchRealItems(serviceGroup, serviceName, id)
		assert.NoError(c, err)
		assert.Len(c, items, want, msg)
	}, 10*time.Second, 200*time.Millisecond)
}

// seedRealDuplicates creates n separate Secret Service items that all share id's
// stable identity triple but carry a distinct volatile attribute each — exactly
// how issue #446 accumulates duplicates: the daemon's replace match fails on the
// differing volatile attributes, so every save mints a fresh item.
func seedRealDuplicates(t *testing.T, serviceGroup, serviceName string, id secrets.ID, n int) {
	t.Helper()
	// context.Background(), not t.Context(): this direct-daemon helper also runs
	// from t.Cleanup, where t.Context() is already cancelled, which would tear
	// the connection down before the Auth handshake completes.
	svc, err := kc.NewService(context.Background())
	require.NoError(t, err)
	defer func() { _ = svc.Close() }()

	session, err := svc.OpenSession(context.Background(), kc.AuthenticationDHAES)
	require.NoError(t, err)
	defer svc.CloseSession(context.Background(), session)

	collection, err := getDefaultCollection(context.Background(), svc)
	require.NoError(t, err)

	// Talking to the daemon directly skips the unlock the store does internally,
	// and gnome-keyring reports even the passwordless 'login' collection as
	// locked until then.
	ensureUnlocked(t, svc, collection)

	label := serviceGroup + ":" + serviceName + ":" + id.String()
	for i := range n {
		sessSecret, err := session.NewSecret(fmt.Appendf(nil, "seed-user:seed-pass-%d", i))
		require.NoError(t, err)

		attrs := map[string]string{
			// volatile: distinct per item, so each CreateItem adds a new one
			// rather than replacing — the duplicate-accumulation pattern.
			"nonce": fmt.Sprintf("seed-%d", i),
		}
		safelySetMetadata(serviceGroup, serviceName, attrs)
		safelySetID(id, attrs)

		// Seed directly against the daemon, but stay relock-aware: a prior op's
		// closing connection can relock the collection between the unlock above
		// and this create (see withRelockRetry), which would otherwise fail the
		// seed with "Cannot create an item in a locked collection".
		err = withRelockRetry(context.Background(), svc, collection, func() error {
			_, createErr := svc.CreateItem(context.Background(), collection, kc.NewSecretProperties(label, attrs), sessSecret, kc.ReplaceBehaviorDoNotReplace)
			return createErr
		})
		require.NoError(t, err)
	}
}

// purgeRealItems removes every item for id, draining any leftover duplicates so
// the test cannot leak state. It unlocks the collection first (DeleteItem fails
// on a locked collection) and deletes all matches, asserting success so a silent
// cleanup failure surfaces as a leak rather than corrupting a later test.
func purgeRealItems(t *testing.T, serviceGroup, serviceName string, id secrets.ID) {
	t.Helper()
	// context.Background(), not t.Context(): purgeRealItems runs from t.Cleanup,
	// where t.Context() is already cancelled, which would tear the connection
	// down before the Auth handshake completes.
	svc, err := kc.NewService(context.Background())
	require.NoError(t, err)
	defer func() { _ = svc.Close() }()

	collection, err := getDefaultCollection(context.Background(), svc)
	require.NoError(t, err)
	ensureUnlocked(t, svc, collection)

	attrs := map[string]string{}
	safelySetMetadata(serviceGroup, serviceName, attrs)
	safelySetID(id, attrs)
	items, err := svc.SearchCollection(context.Background(), collection, attrs)
	require.NoError(t, err)
	for _, item := range items {
		require.NoError(t, withRelockRetry(context.Background(), svc, collection, func() error {
			return svc.DeleteItem(context.Background(), item)
		}))
	}
}

// TestKeychainCollapsesExistingDuplicates is the issue #446 backlog test against
// a real Secret Service: given several duplicate items already stored under one
// identity, a single Save must update one item in place and delete the rest,
// leaving exactly one item holding the latest secret.
func TestKeychainCollapsesExistingDuplicates(t *testing.T) {
	id := secrets.MustParseID(dedupServiceGroup + "/" + dedupServiceName + "/backlog")
	t.Cleanup(func() { purgeRealItems(t, dedupServiceGroup, dedupServiceName, id) })

	// Pre-existing backlog: three duplicate items for one identity.
	seedRealDuplicates(t, dedupServiceGroup, dedupServiceName, id, 3)
	require.Len(t, findRealItems(t, dedupServiceGroup, dedupServiceName, id), 3, "precondition: three duplicates seeded")

	ks, err := New(t.Context(), dedupServiceGroup, dedupServiceName, func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.NoError(t, err)

	require.NoError(t, ks.Save(t.Context(), id, &mocks.MockCredential{
		Username: "backlog-user",
		Password: "final-password",
	}))

	requireItemCount(t, dedupServiceGroup, dedupServiceName, id, 1,
		"a single Save must collapse the duplicate backlog to one item")

	got, err := ks.Get(t.Context(), id)
	require.NoError(t, err)
	assert.Equal(t, "final-password", got.(*mocks.MockCredential).Password,
		"the surviving item must hold the latest secret")
}

// TestKeychainSaveDoesNotAccumulate is the forward-looking issue #446 test
// against a real Secret Service: saving the same identity repeatedly with
// metadata that changes on every save (mimicking volatile JWT claims) must keep
// exactly one item, never minting duplicates.
func TestKeychainSaveDoesNotAccumulate(t *testing.T) {
	id := secrets.MustParseID(dedupServiceGroup + "/" + dedupServiceName + "/no-accumulate")
	t.Cleanup(func() { purgeRealItems(t, dedupServiceGroup, dedupServiceName, id) })

	ks, err := New(t.Context(), dedupServiceGroup, dedupServiceName, func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.NoError(t, err)

	const saves = 5
	for i := range saves {
		require.NoError(t, ks.Save(t.Context(), id, &mocks.MockCredential{
			Username: "no-accumulate-user",
			Password: fmt.Sprintf("password-%d", i),
			Attributes: map[string]string{
				"nonce": fmt.Sprintf("%d", i), // volatile: differs every save
			},
		}))
	}

	requireItemCount(t, dedupServiceGroup, dedupServiceName, id, 1,
		"saving with changing metadata must not accumulate duplicate items")

	got, err := ks.Get(t.Context(), id)
	require.NoError(t, err)
	actual := got.(*mocks.MockCredential)
	assert.Equal(t, fmt.Sprintf("password-%d", saves-1), actual.Password)
	assert.Equal(t, fmt.Sprintf("%d", saves-1), actual.Attributes["nonce"],
		"the surviving item's metadata must be refreshed in place")
}

// Needs a live password-protected keyring (see scripts/gnome-keyring-locked);
// on a passwordless keyring the unlock succeeds and the operation passes.
func TestKeychainLiveLockedCollection(t *testing.T) {
	if os.Getenv("TEST_KEYCHAIN_LOCKED_COLLECTION") == "" {
		t.Skip("TEST_KEYCHAIN_LOCKED_COLLECTION not set; needs a live password-protected keyring")
	}

	svc, err := kc.NewService(context.Background())
	require.NoError(t, err)
	defer func() { _ = svc.Close() }()

	collection, err := getDefaultCollection(context.Background(), svc)
	require.NoError(t, err)
	require.NoError(t, svc.LockItems(context.Background(), []dbus.ObjectPath{collection}))
	locked, err := svc.IsLocked(context.Background(), collection)
	require.NoError(t, err)
	require.True(t, locked, "collection must be locked; is the keyring password-protected?")

	ks := setupKeychain(t, nil)
	start := time.Now()
	_, err = ks.Get(t.Context(), secrets.MustParseID("com.test.test/test/bob"))
	elapsed := time.Since(start)

	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCollectionLocked)
	assert.ErrorContains(t, err, string(collection), "the error must name the locked collection")
	assert.Less(t, elapsed, 15*time.Second,
		"a locked collection must fail fast, not sit out the full prompt timeout")
}

// TestNewProbeSucceeds asserts the eager availability probe passes for a
// reachable backend: New returns a usable store, dialing exactly one connection
// and closing it (honoring the leak contract).
func TestNewProbeSucceeds(t *testing.T) {
	fake := &fakeService{} // availableErr nil -> backend reachable
	withFakeService(t, fake)

	ks, err := New(t.Context(), "com.test.test", "test", func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.NoError(t, err)
	require.NotNil(t, ks)
	assert.Equal(t, int64(1), fake.opened.Load(), "the probe dials exactly one connection")
	assert.Equal(t, fake.opened.Load(), fake.closed.Load(), "the probe must close its connection")
}

// TestNewProbeNoOwner asserts that when the session bus is reachable but no
// process owns org.freedesktop.secrets, New fails eagerly with
// ErrKeychainUnavailable wrapping the no-owner cause — and NOT
// ErrNoDefaultCollection, which is a distinct (reachable-but-uninitialized)
// condition the probe deliberately does not assert against.
func TestNewProbeNoOwner(t *testing.T) {
	fake := &fakeService{availableErr: kc.ErrNoSecretService}
	withFakeService(t, fake)

	_, err := New(t.Context(), "com.test.test", "test", func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeychainUnavailable)
	assert.ErrorIs(t, err, errNoSecretServiceOwner)
	assert.NotErrorIs(t, err, ErrNoDefaultCollection)
}

// TestNewProbeNoSessionBus asserts that a failure to dial the session bus (the
// WSL / headless case) surfaces eagerly as ErrKeychainUnavailable wrapping the
// session-bus cause, preserving the underlying dial error for diagnostics.
func TestNewProbeNoSessionBus(t *testing.T) {
	orig := newService
	t.Cleanup(func() { newService = orig })
	dialErr := errors.New("dbus: dial failed")
	newService = func(context.Context, time.Time) (secretService, error) { return nil, dialErr }

	_, err := New(t.Context(), "com.test.test", "test", func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeychainUnavailable)
	assert.ErrorIs(t, err, errSessionBusUnavailable)
	assert.ErrorIs(t, err, dialErr, "the underlying dial error must be preserved")
}

// TestNewProbeTransportError asserts that a transport/timeout error from the
// availability probe (anything other than the no-owner sentinel) is reported
// under ErrKeychainUnavailable WITHOUT being mislabeled as the no-owner cause.
func TestNewProbeTransportError(t *testing.T) {
	transportErr := errors.New("connection reset")
	fake := &fakeService{availableErr: transportErr}
	withFakeService(t, fake)

	_, err := New(t.Context(), "com.test.test", "test", func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeychainUnavailable)
	assert.ErrorIs(t, err, transportErr)
	assert.NotErrorIs(t, err, errNoSecretServiceOwner, "a transport error must not be labeled as no-owner")
}

// TestNewProbeShape guards that the eager probe does exactly the work it is
// supposed to and nothing more: New runs the availability check exactly once,
// over a single connection it dials and closes, and reaches for no read, write,
// or unlock operation on the service interface.
//
// NOTE: this constrains the *probe's call shape through the secretService seam*;
// it is NOT the prompt-safety proof. The prompt-safety guarantee — that the
// query is answered by the D-Bus daemon and never forwarded to
// org.freedesktop.secrets, so it cannot reach PromptAndWait — lives in the real
// [kc.SecretService.Available] (NameHasOwner on the bus daemon object with
// FlagNoAutoStart) and is documented there; the fake bypasses that mechanism.
func TestNewProbeShape(t *testing.T) {
	fake := &fakeService{}
	withFakeService(t, fake)

	_, err := New(t.Context(), "com.test.test", "test", func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.NoError(t, err)

	// The probe actually ran (so this test fails if ensureAvailable becomes a
	// no-op) and balanced its one connection.
	assert.Equal(t, 1, fake.availableCalls, "the probe must run the availability check exactly once")
	assert.Equal(t, int64(1), fake.opened.Load(), "the probe dials exactly one connection")
	assert.Equal(t, fake.opened.Load(), fake.closed.Load(), "the probe must close its connection")

	// It performs no item read/write/unlock through the service interface.
	assert.Zero(t, fake.unlockCalls, "the probe must not unlock")
	assert.Zero(t, fake.createCalls, "the probe must not create items")
	assert.Zero(t, fake.deleteCalls, "the probe must not delete items")
	assert.Zero(t, fake.setSecretCalls, "the probe must not write secrets")
	assert.Zero(t, fake.getSecretCalls, "the probe must not read secrets")
}

// TestNewProbeContextCanceled asserts the caller's context reaches the probe:
// New with an already-canceled context fails with ErrKeychainUnavailable
// wrapping context.Canceled, rather than ignoring the context.
func TestNewProbeContextCanceled(t *testing.T) {
	fake := &fakeService{}
	withFakeService(t, fake)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := New(ctx, "com.test.test", "test", func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeychainUnavailable)
	assert.ErrorIs(t, err, context.Canceled, "the caller's context cancellation must surface")
	assert.NotErrorIs(t, err, errNoSecretServiceOwner, "cancellation must not be labeled as no-owner")
}

// TestNewProbeAppliesDefaultTimeout asserts that when the caller passes a
// context with no deadline (e.g. context.Background()), New still bounds the
// probe with defaultProbeTimeout so construction cannot hang indefinitely on an
// unresponsive backend.
func TestNewProbeAppliesDefaultTimeout(t *testing.T) {
	fake := &fakeService{}
	withFakeService(t, fake)

	before := time.Now()
	_, err := New(context.Background(), "com.test.test", "test", func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.NoError(t, err)
	require.True(t, fake.availableCtxHasDeadline,
		"the probe context must carry the default deadline when the caller sets none")
	// And it must be the *default* deadline, not some other (e.g. much larger)
	// value — otherwise "stays responsive on an unreachable host" is not upheld.
	// The probe runs against a fake in well under the tolerance, so the observed
	// deadline sits within [before+default, before+default+tolerance].
	assert.WithinDuration(t, before.Add(defaultProbeTimeout), fake.availableCtxDeadline, time.Second,
		"the probe deadline must be defaultProbeTimeout out, not an arbitrary value")
}

// TestNewProbeRespectsCallerDeadline asserts a caller-supplied deadline takes
// precedence over the internal default: New must not replace a deadline the
// caller already set.
func TestNewProbeRespectsCallerDeadline(t *testing.T) {
	fake := &fakeService{}
	withFakeService(t, fake)

	// A deadline far longer than defaultProbeTimeout: if New wrongly imposed its
	// own default, the observed deadline would be ~defaultProbeTimeout out, not
	// this one.
	deadline := time.Now().Add(time.Hour)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()

	_, err := New(ctx, "com.test.test", "test", func(_ context.Context, _ secrets.ID) secrets.Secret {
		return &mocks.MockCredential{}
	})
	require.NoError(t, err)
	require.True(t, fake.availableCtxHasDeadline)
	assert.WithinDuration(t, deadline, fake.availableCtxDeadline, time.Second,
		"the caller's deadline must reach the probe unchanged")
}

func TestResolveDefaultCollection(t *testing.T) {
	const customCollection = dbus.ObjectPath("/org/freedesktop/secrets/collection/custom")

	tests := []struct {
		name        string
		collections []dbus.ObjectPath
		aliasPath   dbus.ObjectPath
		want        dbus.ObjectPath
		wantErr     error
	}{
		{
			name:        "prefers login collection when present",
			collections: []dbus.ObjectPath{customCollection, loginKeychainObjectPath},
			// even if the alias points elsewhere, login wins
			aliasPath: customCollection,
			want:      loginKeychainObjectPath,
		},
		{
			name:        "falls back to default alias when login is absent",
			collections: []dbus.ObjectPath{customCollection},
			aliasPath:   customCollection,
			want:        customCollection,
		},
		{
			name: "rejects null path from unassigned default alias",
			// headless host: no login collection, no default alias set, so
			// ReadAlias returns the null object path "/"
			collections: []dbus.ObjectPath{},
			aliasPath:   nullObjectPath,
			wantErr:     ErrNoDefaultCollection,
		},
		{
			name:        "rejects syntactically invalid alias path",
			collections: []dbus.ObjectPath{},
			aliasPath:   dbus.ObjectPath(""),
			// distinct from the null-path case; see resolveDefaultCollection
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveDefaultCollection(tt.collections, tt.aliasPath)

			switch {
			case tt.wantErr != nil:
				assert.ErrorIs(t, err, tt.wantErr)
				assert.Empty(t, got)
			case tt.want == "":
				// invalid path case: an error is expected, value is empty
				require.Error(t, err)
				assert.Empty(t, got)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}
