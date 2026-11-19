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

package commands

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUninstallCommandOptions(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{"", "plugins", "./plugins"} {
		_, err := UninstallCommand(dir)
		assert.ErrorContains(t, err, "absolute path", dir)
	}
	cmd, err := UninstallCommand(t.TempDir())
	require.NoError(t, err)
	assert.Equal(t, "uninstall", cmd.Name())
}

func TestUninstallCommand(t *testing.T) {
	t.Parallel()
	pluginDir := func(t *testing.T, names ...string) string {
		t.Helper()
		dir := t.TempDir()
		for _, name := range names {
			require.NoError(t, os.WriteFile(filepath.Join(dir, withExeSuffix(name)), []byte("binary"), 0o755))
		}
		return dir
	}
	uninstall := func(t *testing.T, dir string, args ...string) (string, error) {
		t.Helper()
		return execute(t, newUninstallCommand(dir), nil, args...)
	}
	acme, other, third := withExeSuffix("acme"), withExeSuffix("other"), withExeSuffix("third")

	t.Run("deletes the plugin", func(t *testing.T) {
		t.Parallel()
		dir := pluginDir(t, "acme", "other")
		out, err := uninstall(t, dir, "acme")
		require.NoError(t, err, out)
		assert.Equal(t, []string{other}, dirNames(t, dir))
		assert.Equal(t, "Uninstalled "+acme+" from "+dir+"\nRestart the secrets engine to apply the change.\n", out)
	})
	t.Run("deletes several plugins", func(t *testing.T) {
		t.Parallel()
		dir := pluginDir(t, "acme", "other", "third")
		out, err := uninstall(t, dir, "third", "acme", "third")
		require.NoError(t, err, out)
		assert.Equal(t, []string{other}, dirNames(t, dir))
		assert.Equal(t, "Uninstalled "+third+" from "+dir+"\n"+
			"Uninstalled "+acme+" from "+dir+"\n"+
			"Restart the secrets engine to apply the change.\n", out)
	})
	t.Run("deletes a plugin named twice in different case once", func(t *testing.T) {
		t.Parallel()
		dir := pluginDir(t, "acme", "other")
		if _, err := os.Lstat(filepath.Join(dir, withExeSuffix("ACME"))); err != nil {
			t.Skip("needs a case-insensitive file system")
		}
		out, err := uninstall(t, dir, "acme", "ACME")
		require.NoError(t, err, out)
		assert.Equal(t, []string{other}, dirNames(t, dir))
	})
	t.Run("deletes every hard link named", func(t *testing.T) {
		t.Parallel()
		dir := pluginDir(t, "acme", "other")
		if err := os.Link(filepath.Join(dir, acme), filepath.Join(dir, third)); err != nil {
			t.Skip("needs hard links: " + err.Error())
		}
		out, err := uninstall(t, dir, "acme", "third")
		require.NoError(t, err, out)
		assert.Equal(t, []string{other}, dirNames(t, dir))
		assert.Equal(t, "Uninstalled "+acme+" from "+dir+"\n"+
			"Uninstalled "+third+" from "+dir+"\n"+
			"Restart the secrets engine to apply the change.\n", out)
	})
	t.Run("missing plugin deletes nothing", func(t *testing.T) {
		t.Parallel()
		dir := pluginDir(t, "acme")
		out, err := uninstall(t, dir, "acme", "missing")
		require.ErrorIs(t, err, fs.ErrNotExist, out)
		assert.ErrorContains(t, err, "plugin missing is not installed in "+dir)
		assert.Equal(t, []string{acme}, dirNames(t, dir))
	})
	t.Run("rejects a name with a directory", func(t *testing.T) {
		t.Parallel()
		parent := t.TempDir()
		dir := filepath.Join(parent, "plugins")
		require.NoError(t, os.Mkdir(dir, 0o755))
		outside := filepath.Join(parent, withExeSuffix("outside"))
		require.NoError(t, os.WriteFile(outside, []byte("keep"), 0o600))
		for _, name := range []string{"", ".", "..", "/", "../outside", outside} {
			out, err := uninstall(t, dir, name)
			assert.ErrorContains(t, err, "invalid plugin name", name, out)
		}
		assert.FileExists(t, outside)
	})
	t.Run("refuses a directory", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		sub := filepath.Join(dir, acme)
		require.NoError(t, os.Mkdir(sub, 0o755))
		out, err := uninstall(t, dir, "acme")
		assert.ErrorContains(t, err, "is a directory, not a plugin", out)
		assert.DirExists(t, sub)
	})
	t.Run("requires a name", func(t *testing.T) {
		t.Parallel()
		dir := pluginDir(t, "acme")
		out, err := uninstall(t, dir)
		assert.ErrorContains(t, err, "requires at least 1 arg", out)
		assert.Equal(t, []string{acme}, dirNames(t, dir))
	})
}
