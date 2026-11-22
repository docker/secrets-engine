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
	"testing"

	dbus "github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

type dismissablePrompt struct {
	prompt    func()
	dismissed chan struct{}
}

func (p dismissablePrompt) Prompt(string) *dbus.Error {
	p.prompt()
	return nil
}

func (p dismissablePrompt) Dismiss() *dbus.Error {
	p.dismissed <- struct{}{}
	return nil
}

// A prompt belongs to the connection that requested it. A store keeps its
// connection after an operation, so a wait that gives up must dismiss the
// prompt itself; otherwise it stays open in the backend.
func TestPromptAndWaitDismissesAbandonedPrompt(t *testing.T) {
	const (
		promptIface = "org.freedesktop.Secret.Prompt"
		promptPath  = dbus.ObjectPath("/org/freedesktop/secrets/prompt/p1")
	)
	svc, backend := newDelayedSessionService(t)
	signals := make(chan *dbus.Signal, 16)
	svc.conn.Signal(signals)
	svc.signalCh = signals

	ctx, cancel := context.WithCancel(t.Context())
	prompt := dismissablePrompt{prompt: cancel, dismissed: make(chan struct{}, 1)}
	require.NoError(t, backend.conn.Export(prompt, promptPath, promptIface))

	_, err := svc.PromptAndWait(ctx, promptPath)
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, svc.conn.Connected(), "the connection outlives the abandoned wait")

	select {
	case <-prompt.dismissed:
	default:
		t.Fatal("PromptAndWait gave up on the prompt without dismissing it")
	}
}
