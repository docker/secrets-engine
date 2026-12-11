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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPluginsCommand(t *testing.T) {
	t.Parallel()

	t.Run("requires an absolute plugin directory", func(t *testing.T) {
		t.Parallel()
		for _, dir := range []string{"", "plugins", "./plugins"} {
			_, err := PluginsCommand(dir)
			assert.ErrorContains(t, err, "absolute path", dir)
		}
	})
	t.Run("groups install and uninstall", func(t *testing.T) {
		t.Parallel()
		cmd, err := PluginsCommand(t.TempDir())
		require.NoError(t, err)
		assert.Equal(t, "plugins", cmd.Name())
		var paths []string
		for _, sub := range cmd.Commands() {
			paths = append(paths, sub.CommandPath())
		}
		assert.Equal(t, []string{"plugins install", "plugins uninstall"}, paths)
	})
	t.Run("runs a subcommand", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, withExeSuffix("acme")), []byte("binary"), 0o755))
		cmd, err := PluginsCommand(dir)
		require.NoError(t, err)
		out, err := execute(t, cmd, nil, "uninstall", "acme")
		require.NoError(t, err, out)
		assert.Empty(t, dirNames(t, dir))
	})
}
