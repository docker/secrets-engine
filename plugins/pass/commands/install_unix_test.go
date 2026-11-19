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

//go:build !windows

package commands

import (
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("needs an unprivileged user")
	}
}

func TestParseID(t *testing.T) {
	t.Parallel()
	id, err := parseID("501")
	require.NoError(t, err)
	assert.Equal(t, uint32(501), id)
	for _, s := range []string{"", "-1", "acme", "4294967296"} {
		_, err := parseID(s)
		assert.Error(t, err, s)
	}
}

func TestCallerCredential(t *testing.T) {
	t.Parallel()
	current, err := user.Current()
	require.NoError(t, err)
	groupIDs, err := current.GroupIds()
	require.NoError(t, err)

	cred, err := callerCredential(current)
	require.NoError(t, err)
	assert.Equal(t, strconv.FormatUint(uint64(cred.Uid), 10), current.Uid)
	assert.Equal(t, strconv.FormatUint(uint64(cred.Gid), 10), current.Gid)
	var groups []string
	for _, id := range cred.Groups {
		groups = append(groups, strconv.FormatUint(uint64(id), 10))
	}
	assert.Equal(t, groupIDs, groups)
	assert.Contains(t, groups, current.Gid)
}

func TestInstallCommandUnix(t *testing.T) {
	plugin := noopPluginSource(t)

	t.Run("installs the plugin with mode 0755", func(t *testing.T) {
		pluginDir := t.TempDir()
		out, err := install(t, pluginDir, plugin)
		require.NoError(t, err, out)
		fi, err := os.Stat(filepath.Join(pluginDir, noopPlugin))
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o755), fi.Mode().Perm())
	})
	t.Run("ignores SUDO_UID without root", func(t *testing.T) {
		skipIfRoot(t)
		t.Setenv("SUDO_UID", "0")
		pluginDir := t.TempDir()
		out, err := install(t, pluginDir, plugin)
		require.NoError(t, err, out)
		assert.Equal(t, []string{noopPlugin}, dirNames(t, pluginDir))
	})
}

func TestRunningPlugin(t *testing.T) {
	t.Run("uninstall deletes it and leaves it running", func(t *testing.T) {
		plugin := startRunningPlugin(t)
		out, err := execute(t, newUninstallCommand(plugin.dir), nil, plugin.name)
		require.NoError(t, err, out)
		assert.Empty(t, dirNames(t, plugin.dir))
		assert.True(t, plugin.running())
	})
	t.Run("install replaces it and leaves it running", func(t *testing.T) {
		source := noopPluginSource(t)
		plugin := startRunningPlugin(t)
		path := filepath.Join(plugin.dir, plugin.name)
		before, err := os.Stat(path)
		require.NoError(t, err)

		out, err := install(t, plugin.dir, source, "--name", plugin.name)
		require.NoError(t, err, out)
		after, err := os.Stat(path)
		require.NoError(t, err)
		assert.False(t, os.SameFile(before, after))
		assert.Equal(t, []string{plugin.name}, dirNames(t, plugin.dir))
		assert.True(t, plugin.running())
	})
}

func TestInstallCommandHintsSudo(t *testing.T) {
	skipIfRoot(t)
	t.Parallel()
	pluginDir := t.TempDir()
	require.NoError(t, os.Chmod(pluginDir, 0o555))

	out, err := install(t, pluginDir, t.TempDir())
	require.ErrorIs(t, err, fs.ErrPermission, out)
	assert.Equal(t, "Error: installing to "+pluginDir+": permission denied\n\n"+
		"Rerun the command with sudo. sudo runs commands with its own PATH, which often leaves out the Go installation.\n"+
		"To keep your PATH:\n\n"+
		"    sudo env \"PATH=$PATH\" install PACKAGE\n", out)
	assert.Empty(t, dirNames(t, pluginDir))
}

func TestUninstallCommandHintsSudo(t *testing.T) {
	skipIfRoot(t)
	t.Parallel()
	pluginDir := t.TempDir()
	path := filepath.Join(pluginDir, "myplugin")
	require.NoError(t, os.WriteFile(path, []byte("binary"), 0o755))
	require.NoError(t, os.Chmod(pluginDir, 0o555))
	t.Cleanup(func() { _ = os.Chmod(pluginDir, 0o755) })

	out, err := execute(t, newUninstallCommand(pluginDir), nil, "myplugin")
	require.ErrorIs(t, err, fs.ErrPermission, out)
	assert.Equal(t, "Error: remove "+path+": permission denied\n\n"+escalationHint+"\n", out)
	assert.FileExists(t, path)
}
