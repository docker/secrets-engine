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

package secretservice

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func silentBus(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("", "bus")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "bus")
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		close(done)
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				<-done
				_ = conn.Close()
			}()
		}
	}()
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+path)
}

func TestNewServiceBoundsHandshakeWithoutDeadline(t *testing.T) {
	silentBus(t)
	orig := handshakeTimeout
	t.Cleanup(func() { handshakeTimeout = orig })
	handshakeTimeout = 50 * time.Millisecond

	start := time.Now()
	svc, err := NewService(context.Background())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Nil(t, svc)
	assert.Less(t, time.Since(start), 5*time.Second, "a silent bus must not block the dial")
}

func TestNewServiceCallerDeadlineBoundsHandshake(t *testing.T) {
	silentBus(t)
	orig := handshakeTimeout
	t.Cleanup(func() { handshakeTimeout = orig })
	handshakeTimeout = time.Hour

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	svc, err := NewService(ctx)
	require.Error(t, err)
	assert.Nil(t, svc)
	assert.Less(t, time.Since(start), 5*time.Second, "the caller's deadline must bound the handshake")
}

func TestStoreHandshakeUsesEarlierDeadline(t *testing.T) {
	for _, shorter := range []string{"caller", "default"} {
		t.Run(shorter, func(t *testing.T) {
			silentBus(t)
			original := handshakeTimeout
			t.Cleanup(func() { handshakeTimeout = original })
			handshakeTimeout = 50 * time.Millisecond
			budget := time.Hour
			if shorter == "caller" {
				handshakeTimeout, budget = budget, handshakeTimeout
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			watchdog := time.AfterFunc(5*time.Second, cancel)
			defer watchdog.Stop()

			svc, err := NewServiceWithHandshakeDeadline(ctx, time.Now().Add(budget))
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.Nil(t, svc)
			require.NoError(t, ctx.Err())
		})
	}
}
