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

package parse

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/docker/secrets-engine/plugin/rpc"
)

func TestPatterns(t *testing.T) {
	t.Parallel()

	t.Run("requires at least one pattern", func(t *testing.T) {
		_, err := Patterns(nil)
		require.Error(t, err)
		assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
		assert.ErrorContains(t, err, "at least one pattern is required")
	})

	t.Run("rejects an invalid pattern", func(t *testing.T) {
		_, err := Patterns([]string{"docker/auth/hub/joe", ""})
		require.Error(t, err)
		assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
		assert.ErrorContains(t, err, `invalid pattern ""`)
	})

	t.Run("parses the patterns in order", func(t *testing.T) {
		patterns, err := Patterns([]string{"docker/auth/hub/joe", "acme/api-token"})
		require.NoError(t, err)
		require.Len(t, patterns, 2)
		assert.Equal(t, "docker/auth/hub/joe", patterns[0].String())
		assert.Equal(t, "acme/api-token", patterns[1].String())
	})
}
