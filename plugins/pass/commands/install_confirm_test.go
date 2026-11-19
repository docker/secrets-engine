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
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func confirmCommand(stdin io.Reader) *cobra.Command {
	cmd := &cobra.Command{}
	cmd.SetIn(stdin)
	cmd.SetErr(io.Discard)
	return cmd
}

func TestConfirmInstallInterrupt(t *testing.T) {
	t.Run("closed stdin without an interrupt asks for --yes after the grace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			err := confirmInstall(context.Background(), confirmCommand(strings.NewReader("")), "")
			require.ErrorIs(t, err, errNoConfirmation)
			assert.Equal(t, interruptGrace, time.Since(start))
		})
	})
	t.Run("interrupt within the grace after stdin closes cancels", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			start := time.Now()
			result := make(chan error, 1)
			go func() { result <- confirmInstall(ctx, confirmCommand(strings.NewReader("")), "") }()

			synctest.Wait()
			require.Empty(t, result)
			cancel()
			require.ErrorIs(t, <-result, errInstallCancelled)
			assert.Zero(t, time.Since(start))
		})
	})
	t.Run("interrupt while waiting for an answer cancels", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stdin, keyboard := io.Pipe()
			defer func() { _ = keyboard.Close() }()
			result := make(chan error, 1)
			go func() { result <- confirmInstall(ctx, confirmCommand(stdin), "") }()

			synctest.Wait()
			require.Empty(t, result)
			cancel()
			require.ErrorIs(t, <-result, errInstallCancelled)
		})
	})
	t.Run("interrupt before stdin closes cancels", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			stdin, keyboard := io.Pipe()
			require.NoError(t, keyboard.Close())
			err := confirmInstall(ctx, confirmCommand(stdin), "")
			require.ErrorIs(t, err, errInstallCancelled)
		})
	})
}
