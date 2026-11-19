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

//go:build windows

package commands

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithExeSuffix(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"acme":      "acme.exe",
		"acme.exe":  "acme.exe",
		"acme.EXE":  "acme.exe",
		"acme.Exe":  "acme.exe",
		"acme.tool": "acme.tool.exe",
		"ACME":      "ACME.exe",
	} {
		assert.Equal(t, want, withExeSuffix(name), name)
	}
}

func TestRunningPluginHint(t *testing.T) {
	plugin := startRunningPlugin(t)

	t.Run("uninstall", func(t *testing.T) {
		out, err := execute(t, newUninstallCommand(plugin.dir), nil, plugin.name)
		require.Error(t, err, out)
		assert.Contains(t, out, busyHint)
		assert.Equal(t, []string{plugin.name}, dirNames(t, plugin.dir))
		assert.True(t, plugin.running())
	})
	t.Run("install", func(t *testing.T) {
		out, err := install(t, plugin.dir, noopPluginSource(t), "--name", plugin.name)
		require.Error(t, err, out)
		assert.Contains(t, out, busyHint)
		assert.Equal(t, []string{plugin.name}, dirNames(t, plugin.dir))
		assert.True(t, plugin.running())
	})
}
