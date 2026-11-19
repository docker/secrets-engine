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
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/docker/secrets-engine/plugin"
	pluginapi "github.com/docker/secrets-engine/plugin/api"
	pluginsv1 "github.com/docker/secrets-engine/plugin/api/plugins/v1"
	"github.com/docker/secrets-engine/plugin/api/plugins/v1/pluginsv1rpc"
	"github.com/docker/secrets-engine/plugin/ipc"
)

type runningPluginProvider struct{}

func (runningPluginProvider) GetSecrets(context.Context, plugin.Pattern) ([]plugin.Envelope, error) {
	return nil, plugin.ErrNotFound
}

func runAsPlugin() int {
	stub, err := plugin.NewSecretsProvider(runningPluginProvider{}, plugin.Config{
		Version:               plugin.MustNewVersion("v1"),
		SecretsProviderConfig: &plugin.SecretsProviderConfig{Pattern: plugin.MustParsePattern("*")},
	})
	if err == nil {
		err = stub.Run(context.Background())
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

type engineRegistrar struct {
	registered func()
}

func (e engineRegistrar) RegisterPlugin(context.Context, *pluginsv1.RegisterPluginRequest) (*pluginsv1.RegisterPluginResponse, error) {
	e.registered()
	return pluginsv1.RegisterPluginResponse_builder{
		EngineName:    new("test"),
		EngineVersion: new("v1.0.0"),
	}.Build(), nil
}

type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}
func (discardLogger) Errorf(string, ...any) {}

type runningPlugin struct {
	dir    string
	name   string
	exited <-chan struct{}
}

func (p runningPlugin) running() bool {
	select {
	case <-p.exited:
		return false
	default:
		return true
	}
}

func startRunningPlugin(t *testing.T) runningPlugin {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	dir := t.TempDir()
	name := withExeSuffix("running-plugin")
	require.NoError(t, copyExecutable(exe, filepath.Join(dir, name)))
	cmd := exec.Command(filepath.Join(dir, name))
	conn, fds, err := ipc.NewConnectionPair(cmd)
	require.NoError(t, err)
	launch, err := (&ipc.PluginConfigFromEngine{
		Name:                name,
		RegistrationTimeout: time.Minute,
		Custom:              fds.ToCustomCfg(),
	}).ToString()
	require.NoError(t, err)
	cmd.Env = append(os.Environ(), pluginapi.PluginLaunchedByEngineVar+"="+launch)
	cmd.Stderr = os.Stderr

	registered := make(chan struct{})
	mux := http.NewServeMux()
	mux.Handle(pluginsv1rpc.NewRegisterServiceHandler(engineRegistrar{registered: sync.OnceFunc(func() { close(registered) })}))
	engine, _, err := ipc.NewServerIPC(discardLogger{}, conn, mux, nil)
	require.NoError(t, err)

	require.NoError(t, cmd.Start())
	require.NoError(t, fds.Close())
	exited := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = engine.Close()
		<-exited
		assert.NoError(t, exitErr)
	})

	select {
	case <-registered:
	case <-exited:
		t.Fatalf("plugin exited before it registered: %v", exitErr)
	}
	return runningPlugin{dir: dir, name: name, exited: exited}
}
