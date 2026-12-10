// This test file should only be run locally and requires a Secret Service
// keyring with a default collection created.
// It should prompt you for your keyring password twice.

//go:build linux
// +build linux

package secretservice

import (
	"context"
	"testing"

	dbus "github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

func TestKeyringPlain(t *testing.T) {
	testKeyring(t, AuthenticationInsecurePlain)
}

func TestKeyringDH(t *testing.T) {
	testKeyring(t, AuthenticationDHAES)
}

func testKeyring(t *testing.T, mode AuthenticationMode) {
	srv, err := NewService(t.Context())
	require.NoError(t, err)
	session, err := srv.OpenSession(t.Context(), mode)
	require.NoError(t, err)
	defer srv.CloseSession(context.Background(), session)

	collection := DefaultCollection

	items, err := srv.SearchCollection(t.Context(), collection, map[string]string{"foo": "bar"})
	require.NoError(t, err)
	require.Equal(t, len(items), 0)

	secret, err := session.NewSecret([]byte("secret"))
	require.NoError(t, err)

	err = srv.Unlock(t.Context(), []dbus.ObjectPath{collection})
	require.NoError(t, err)

	_, err = srv.CreateItem(t.Context(), collection, NewSecretProperties("testlabel", map[string]string{"foo": "bar"}), secret, ReplaceBehaviorReplace)
	require.NoError(t, err)

	items, err = srv.SearchCollection(t.Context(), collection, map[string]string{"foo": "bar"})
	require.NoError(t, err)
	require.Equal(t, len(items), 1)
	gotItem := items[0]
	secretPlaintext, err := srv.GetSecret(t.Context(), gotItem, *session)
	require.NoError(t, err)
	require.Equal(t, secretPlaintext, []byte("secret"))

	err = srv.DeleteItem(t.Context(), gotItem)
	require.NoError(t, err)

	err = srv.LockItems(t.Context(), []dbus.ObjectPath{collection})
	require.NoError(t, err)
}

func TestGetAll(t *testing.T) {
	srv, err := NewService(t.Context())
	require.NoError(t, err)
	session, err := srv.OpenSession(t.Context(), AuthenticationDHAES)
	require.NoError(t, err)
	defer srv.CloseSession(context.Background(), session)

	collection := DefaultCollection

	secret, err := session.NewSecret([]byte("secret"))
	require.NoError(t, err)

	err = srv.Unlock(t.Context(), []dbus.ObjectPath{collection})
	require.NoError(t, err)

	item, err := srv.CreateItem(t.Context(), collection, NewSecretProperties("testlabel", map[string]string{"username": "testuser"}), secret, ReplaceBehaviorReplace)
	require.NoError(t, err)

	attrs, err := srv.GetAttributes(t.Context(), item)
	require.NoError(t, err)
	require.Equal(t, attrs["username"], "testuser")

	err = srv.DeleteItem(t.Context(), item)
	require.NoError(t, err)
}
