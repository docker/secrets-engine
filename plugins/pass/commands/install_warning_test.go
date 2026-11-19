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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUntrustedWarning(t *testing.T) {
	t.Parallel()
	plain := "WARNING: untrusted code can run on your machine.\n" +
		"example.com/acme/plugin@latest is not verified by Docker. Once installed, the secrets engine runs it with your user's permissions.\n" +
		"Audit its source before you install it.\n\n"
	assert.Equal(t, plain, untrustedWarning("example.com/acme/plugin@latest", false))

	colored := untrustedWarning("example.com/acme/plugin@latest", true)
	assert.Contains(t, colored, ansiBoldYellow+"WARNING: untrusted code can run on your machine."+ansiReset+"\n")
	assert.Contains(t, colored, "Audit its source before you install it."+ansiReset+"\n\n")
}

func TestInstallCommandWarns(t *testing.T) {
	plugin := noopPluginSource(t)
	warning := "WARNING: untrusted code can run on your machine.\n"

	t.Run("with --yes", func(t *testing.T) {
		out, err := install(t, t.TempDir(), plugin)
		require.NoError(t, err, out)
		assert.Contains(t, out, warning)
		assert.NotContains(t, out, "\x1b[")
	})
	t.Run("before the prompt", func(t *testing.T) {
		out, err := installWithAnswer(t, t.TempDir(), "n\n", plugin)
		require.ErrorIs(t, err, errInstallCancelled, out)
		assert.Contains(t, out, warning)
		assert.Less(t, strings.Index(out, warning), strings.Index(out, "Install? [y/N] "))
	})
}
