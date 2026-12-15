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
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	dbus "github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"

	"github.com/docker/secrets-engine/secrets"
	kc "github.com/docker/secrets-engine/store/keychain/internal/go-keychain/secretservice"
	"github.com/docker/secrets-engine/store/mocks"
)

type hookedFake struct {
	*fakeService
	unlock    func(ctx context.Context) error
	getSecret func(call int) ([]byte, error)
	handed    [][]byte
}

func (f *hookedFake) Unlock(ctx context.Context, items []dbus.ObjectPath) error {
	if f.unlock != nil {
		return f.unlock(ctx)
	}
	return f.fakeService.Unlock(ctx, items)
}

func (f *hookedFake) GetSecret(ctx context.Context, item dbus.ObjectPath, s kc.Session) ([]byte, error) {
	if f.getSecret == nil {
		return f.fakeService.GetSecret(ctx, item, s)
	}
	f.getSecretCalls++
	v, err := f.getSecret(f.getSecretCalls)
	if v != nil {
		f.handed = append(f.handed, v)
	}
	return v, err
}

func withHookedFake(t *testing.T, fake *hookedFake) {
	t.Helper()
	orig := newService
	t.Cleanup(func() { newService = orig })
	newService = func(context.Context, time.Time) (secretService, error) {
		fake.opened.Add(1)
		return fake, nil
	}
}

const hookedItem = dbus.ObjectPath("/org/freedesktop/secrets/collection/login/1")

func dropConn(ks secrets.Store) {
	h := &ks.(*keychainStore[secrets.Secret]).conn
	_ = h.lock(context.Background())
	defer h.unlock()
	h.stopIdleLocked()
	h.closeLocked()
}

func TestKeychainDoneContextDoesNotWaitBehindPrompt(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	fake := &hookedFake{fakeService: &fakeService{locked: true}}
	fake.unlock = func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		once.Do(func() { close(entered) })
		<-release
		return nil
	}
	withHookedFake(t, fake)
	ks := setupKeychain(t, nil)
	id := secrets.MustParseID("com.test.test/test/missing")

	aDone := make(chan struct{})
	go func() {
		defer close(aDone)
		_, _ = ks.Get(context.Background(), id)
	}()
	t.Cleanup(func() { close(release); <-aDone })
	<-entered

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	bDone := make(chan error, 1)
	go func() {
		_, err := ks.Get(ctx, id)
		bDone <- err
	}()
	select {
	case err := <-bDone:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("Get with a cancelled context is still blocked behind another caller's unlock prompt")
	}
}

func TestKeychainAbandonedLockWaitLeavesNoGoroutine(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	fake := &hookedFake{fakeService: &fakeService{locked: true}}
	fake.unlock = func(context.Context) error {
		once.Do(func() { close(entered) })
		<-release
		return nil
	}
	withHookedFake(t, fake)
	ks := setupKeychain(t, nil)
	id := secrets.MustParseID("com.test.test/test/missing")

	aDone := make(chan struct{})
	go func() {
		defer close(aDone)
		_, _ = ks.Get(context.Background(), id)
	}()
	t.Cleanup(func() { close(release); <-aDone })
	<-entered

	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 8 {
		_, err := ks.Get(ctx, id)
		require.ErrorIs(t, err, context.Canceled)
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), before, "a caller that gave up left a goroutine waiting for the lock")
}

type restartingFake struct {
	*fakeService
	usersByOwner map[string]map[dbus.ObjectPath]string
}

func (f *restartingFake) SearchCollection(context.Context, dbus.ObjectPath, kc.Attributes) ([]dbus.ObjectPath, error) {
	return slices.Sorted(maps.Keys(f.usersByOwner[f.owner])), nil
}

func (f *restartingFake) GetAttributes(_ context.Context, item dbus.ObjectPath) (kc.Attributes, error) {
	user, ok := f.usersByOwner[f.owner][item]
	if !ok {
		return nil, dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}
	}
	return kc.Attributes{"id": "com.test.test/test/" + user}, nil
}

func (f *restartingFake) GetSecret(_ context.Context, item dbus.ObjectPath, _ kc.Session) ([]byte, error) {
	user, ok := f.usersByOwner[f.owner][item]
	if !ok {
		return nil, dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}
	}
	return []byte(user + ":" + user + "-password"), nil
}

func TestKeychainFilterResolvesItemsAgainAfterBackendRestart(t *testing.T) {
	const (
		item7 = dbus.ObjectPath("/org/freedesktop/secrets/collection/login/7")
		item8 = dbus.ObjectPath("/org/freedesktop/secrets/collection/login/8")
	)
	tests := map[string]struct {
		afterRestart map[dbus.ObjectPath]string
		want         map[string]string
	}{
		"item moved to another path": {
			afterRestart: map[dbus.ObjectPath]string{item7: "bob", item8: "alice"},
			want:         map[string]string{"com.test.test/test/alice": "alice-password"},
		},
		"item gone": {
			afterRestart: map[dbus.ObjectPath]string{item7: "bob"},
			want:         map[string]string{},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			fake := &restartingFake{
				fakeService: &fakeService{owner: ":1.1"},
				usersByOwner: map[string]map[dbus.ObjectPath]string{
					":1.1": {item7: "alice"},
					":1.2": tc.afterRestart,
				},
			}
			orig := newService
			t.Cleanup(func() { newService = orig })
			newService = func(context.Context, time.Time) (secretService, error) { return fake, nil }
			ks := setupKeychain(t, nil)

			restart := func() { fake.owner = ":1.2" }
			creds, err := ks.Filter(t.Context(), reentrantPattern{secrets.MustParsePattern("com.test.test/test/alice"), restart})
			require.NoError(t, err)
			got := map[string]string{}
			for id, cred := range creds {
				got[id.String()] = cred.(*mocks.MockCredential).Password
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestKeychainFilterUnlocksCollectionLockedBeforeRead(t *testing.T) {
	fake := &fakeService{
		items:      []dbus.ObjectPath{hookedItem},
		attributes: kc.Attributes{"id": "com.test.test/test/bob"},
	}
	withFakeService(t, fake)
	ks := setupKeychain(t, nil)

	lock := func() { fake.locked = true }
	creds, err := ks.Filter(t.Context(), reentrantPattern{secrets.MustParsePattern("**"), lock})
	require.NoError(t, err)
	require.Len(t, creds, 1)
	require.Equal(t, 1, fake.unlockCalls)
}

func TestKeychainParallelCallers(t *testing.T) {
	id := secrets.MustParseID("com.test.test/test/bob")
	fake := &hookedFake{fakeService: &fakeService{
		items:      []dbus.ObjectPath{hookedItem},
		attributes: kc.Attributes{"id": id.String()},
	}}
	stale := 0
	fake.getSecret = func(call int) ([]byte, error) {
		if call%7 == 0 {
			stale++
			return nil, fmt.Errorf("failed to get secret: %w", dbus.ErrClosed)
		}
		return []byte("bob:bob-password"), nil
	}
	withHookedFake(t, fake)
	ks := setupKeychain(t, nil)
	opened0 := fake.opened.Load()
	closed0 := fake.closed.Load()

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 50 {
				switch (g + i) % 6 {
				case 0:
					_, _ = ks.Get(t.Context(), id)
				case 1:
					_, _ = ks.Filter(t.Context(), secrets.MustParsePattern("**"))
				case 2:
					_ = ks.Save(t.Context(), id, &mocks.MockCredential{Username: "bob", Password: "pw"})
				case 3:
					_ = ks.Delete(t.Context(), id)
				case 4:
					_, _ = ks.GetAllMetadata(t.Context())
				case 5:
					dropConn(ks)
				}
			}
		})
	}
	wg.Wait()
	dropConn(ks)
	require.Equal(t, fake.opened.Load()-opened0, fake.closed.Load()-closed0, "every dialled connection must be closed")
	h := &ks.(*keychainStore[secrets.Secret]).conn
	_ = h.lock(context.Background())
	defer h.unlock()
	require.Nil(t, h.conn)
	require.Nil(t, h.idle)
	for i, v := range fake.handed {
		for _, b := range v {
			require.Zerof(t, b, "secret buffer %d was not zeroed", i)
		}
	}
}

type failUnmarshal struct{ mocks.MockCredential }

func (*failUnmarshal) Unmarshal([]byte) error { return errors.New("bad") }

func TestKeychainZeroesSecretBuffers(t *testing.T) {
	id := secrets.MustParseID("com.test.test/test/bob")
	type tc struct {
		getSecret func(int) ([]byte, error)
		factory   func(context.Context, secrets.ID) secrets.Secret
		op        func(secrets.Store) error
		wantErr   bool
		wantReads int
		wantDials int64
	}
	val := func() []byte { return []byte("bob:bob-password") }
	filter := func(ks secrets.Store) error {
		_, err := ks.Filter(t.Context(), secrets.MustParsePattern("**"))
		return err
	}
	get := func(ks secrets.Store) error { _, err := ks.Get(t.Context(), id); return err }
	staleOn := func(n int, e error) func(int) ([]byte, error) {
		return func(call int) ([]byte, error) {
			if call == n {
				return nil, fmt.Errorf("failed to get secret: %w", e)
			}
			return val(), nil
		}
	}
	cases := map[string]tc{
		"filter ok":                {op: filter, getSecret: staleOn(0, nil), wantReads: 2},
		"filter stale on 2nd item": {op: filter, getSecret: staleOn(2, dbus.ErrClosed), wantReads: 3},
		"filter lost reply on 2nd": {op: filter, getSecret: staleOn(2, io.EOF), wantErr: true, wantReads: 1},
		"filter item deleted on 2nd": {
			op: filter, wantErr: true, wantReads: 1, wantDials: 1,
			getSecret: staleOn(2, dbus.Error{Name: "org.freedesktop.DBus.Error.UnknownObject"}),
		},
		"filter stale twice": {op: filter, wantErr: true, wantReads: 2, getSecret: func(call int) ([]byte, error) {
			if call%2 == 0 {
				return nil, dbus.ErrClosed
			}
			return val(), nil
		}},
		"filter locked forever on 2nd": {op: filter, wantErr: true, wantReads: 1, getSecret: func(call int) ([]byte, error) {
			if call >= 2 {
				return nil, lockedErr("get secret")
			}
			return val(), nil
		}},
		"filter decode error": {
			op: filter, getSecret: staleOn(0, nil), wantErr: true, wantReads: 2,
			factory: func(context.Context, secrets.ID) secrets.Secret { return &failUnmarshal{} },
		},
		"get ok":         {op: get, getSecret: staleOn(0, nil), wantReads: 1},
		"get stale once": {op: get, getSecret: staleOn(1, dbus.ErrClosed), wantReads: 1},
		"get decode error": {
			op: get, getSecret: staleOn(0, nil), wantErr: true, wantReads: 1,
			factory: func(context.Context, secrets.ID) secrets.Secret { return &failUnmarshal{} },
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			stubRelockSleep(t)
			fake := &hookedFake{fakeService: &fakeService{
				items:      []dbus.ObjectPath{hookedItem, hookedItem + "b"},
				attributes: kc.Attributes{"id": id.String()},
			}, getSecret: c.getSecret}
			withHookedFake(t, fake)
			ks := setupKeychain(t, c.factory)
			err := c.op(ks)
			if c.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Len(t, fake.handed, c.wantReads)
			if c.wantDials > 0 {
				require.Equal(t, c.wantDials+1, fake.opened.Load(), "the probe's dial plus the store's")
			}
			for i, v := range fake.handed {
				for _, b := range v {
					require.Zerof(t, b, "secret buffer %d was not zeroed", i)
				}
			}
		})
	}
}
