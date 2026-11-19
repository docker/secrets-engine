// Copyright 2025-2026 Docker, Inc.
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
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/docker/secrets-engine/client"
	"github.com/docker/secrets-engine/client/dockerhub"
	pluginapi "github.com/docker/secrets-engine/plugin/api"
	"github.com/docker/secrets-engine/plugin/api/resolver"
	"github.com/docker/secrets-engine/plugin/api/resolver/v1/resolverv1rpc"
	"github.com/docker/secrets-engine/secrets"
)

const (
	helperWrapperEnv = "GO_PASS_RUN_WRAPPER"
	helperActiveEnv  = "GO_PASS_RUN_HELPER_ACTIVE"
	helperExitEnv    = "GO_PASS_RUN_HELPER_EXIT"
	helperSleepEnv   = "GO_PASS_RUN_HELPER_SLEEP"
	// helperCheckEnv holds KEY=WANT: the leaf child exits 3 unless its KEY
	// equals WANT, which proves a reference was resolved before exec.
	helperCheckEnv = "GO_PASS_RUN_HELPER_CHECK"
	// helperSocketEnv makes the wrapper target this socket with no request
	// timeout, forcing the preflight ping to run.
	helperSocketEnv = "GO_PASS_RUN_HELPER_SOCKET"
)

func TestMain(m *testing.M) {
	if os.Getenv(pluginapi.PluginLaunchedByEngineVar) != "" {
		os.Exit(runAsPlugin())
	}
	if os.Getenv(helperWrapperEnv) != "" {
		// Unset so the grandchild does not recurse into wrapper mode.
		_ = os.Unsetenv(helperWrapperEnv)
		runAsWrapper()
		return // unreachable; runAsWrapper exits
	}
	if os.Getenv(helperActiveEnv) != "" {
		if os.Getenv(helperSleepEnv) != "" {
			// Signal-handling test: announce readiness, then block until a
			// signal kills us with its default disposition (so the wrapper
			// observes a signaled exit, not a normal one).
			_, _ = fmt.Fprintln(os.Stderr, "READY")
			select {}
		}
		if v := os.Getenv(helperCheckEnv); v != "" {
			key, want, _ := strings.Cut(v, "=")
			if os.Getenv(key) != want {
				os.Exit(3)
			}
		}
		code := 0
		if v := os.Getenv(helperExitEnv); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				code = n
			}
		}
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func runAsWrapper() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	// bounded timeout skips the preflight ping; no engine needed
	ropts := []ClientOption{WithTimeout(time.Second)}
	if socket := os.Getenv(helperSocketEnv); socket != "" {
		ropts = []ClientOption{WithSocketPath(socket)}
	}
	cmd, err := RunCommand(ropts...)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cmd.SetArgs([]string{exe})
	cmd.SetContext(context.Background())
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err = cmd.Execute()
	var exitErr *ExitCodeError
	if errors.As(err, &exitErr) {
		os.Exit(exitErr.Code)
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(0)
}

func TestParseEnv(t *testing.T) {
	t.Parallel()

	t.Run("plain values carry no pattern", func(t *testing.T) {
		vars, err := parseEnv([]string{"PATH=/usr/bin", "HOME=/home/x", "EMPTY="})
		require.NoError(t, err)
		assert.Equal(t, []envVar{
			{key: "PATH", value: "/usr/bin"},
			{key: "HOME", value: "/home/x"},
			{key: "EMPTY"},
		}, vars)
	})

	t.Run("se:// values carry their pattern and keep the original value", func(t *testing.T) {
		vars, err := parseEnv([]string{"SE_TOKEN=se://gh-token", "B=plain", "PG_PWD=se://myapp/postgres/password"})
		require.NoError(t, err)
		assert.Equal(t, []envVar{
			{key: "SE_TOKEN", value: "se://gh-token", pattern: secrets.MustParsePattern("gh-token")},
			{key: "B", value: "plain"},
			{key: "PG_PWD", value: "se://myapp/postgres/password", pattern: secrets.MustParsePattern("myapp/postgres/password")},
		}, vars)
	})

	t.Run("embedded se:// is left untouched", func(t *testing.T) {
		vars, err := parseEnv([]string{"DSN=postgres://user:se://gh-token@host/db"})
		require.NoError(t, err)
		assert.Equal(t, []envVar{{key: "DSN", value: "postgres://user:se://gh-token@host/db"}}, vars)
	})

	t.Run("wildcard reference carries its pattern", func(t *testing.T) {
		vars, err := parseEnv([]string{"X=se://foo/*", "Y=se://**/token"})
		require.NoError(t, err)
		assert.Equal(t, []envVar{
			{key: "X", value: "se://foo/*", pattern: secrets.MustParsePattern("foo/*")},
			{key: "Y", value: "se://**/token", pattern: secrets.MustParsePattern("**/token")},
		}, vars)
	})

	t.Run("invalid pattern hard-fails", func(t *testing.T) {
		vars, err := parseEnv([]string{"X=se://"})
		require.ErrorIs(t, err, secrets.ErrInvalidPattern)
		assert.Nil(t, vars)
		assert.ErrorContains(t, err, "resolving X")
	})
}

func mustParseEnv(t *testing.T, env []string) []envVar {
	t.Helper()
	vars, err := parseEnv(env)
	require.NoError(t, err)
	return vars
}

type mockResolver struct {
	Store map[secrets.ID]string
}

func (m mockResolver) GetSecrets(_ context.Context, pattern secrets.Pattern) ([]secrets.Envelope, error) {
	var result []secrets.Envelope
	for id, v := range m.Store {
		if pattern.Match(id) {
			result = append(result, secrets.Envelope{ID: id, Value: []byte(v)})
		}
	}
	slices.SortFunc(result, func(a, b secrets.Envelope) int {
		return cmp.Compare(a.ID.String(), b.ID.String())
	})
	return result, nil
}

func TestResolveEnv(t *testing.T) {
	t.Parallel()

	mock := mockResolver{
		Store: map[secrets.ID]string{
			secrets.MustParseID("gh-token"):                "ghp_abc123",
			secrets.MustParseID("myapp/postgres/password"): "s3cr3t",
			secrets.MustParseID("other/postgres/password"): "0th3r",
		},
	}

	t.Run("passthrough when no se:// values", func(t *testing.T) {
		in := []string{"PATH=/usr/bin", "HOME=/home/x", "EMPTY="}
		out, err := resolveEnv(t.Context(), mock, mustParseEnv(t, in))
		require.NoError(t, err)
		assert.Equal(t, in, out)
	})

	t.Run("resolves exact se:// reference", func(t *testing.T) {
		in := []string{"PATH=/usr/bin", "SE_TOKEN=se://gh-token"}
		out, err := resolveEnv(t.Context(), mock, mustParseEnv(t, in))
		require.NoError(t, err)
		assert.Equal(t, []string{"PATH=/usr/bin", "SE_TOKEN=ghp_abc123"}, out)
	})

	t.Run("resolves nested ID", func(t *testing.T) {
		in := []string{"PG_PWD=se://myapp/postgres/password"}
		out, err := resolveEnv(t.Context(), mock, mustParseEnv(t, in))
		require.NoError(t, err)
		assert.Equal(t, []string{"PG_PWD=s3cr3t"}, out)
	})

	t.Run("wildcard resolves to the first match", func(t *testing.T) {
		in := []string{"PG_PWD=se://*/postgres/password"}
		out, err := resolveEnv(t.Context(), mock, mustParseEnv(t, in))
		require.NoError(t, err)
		assert.Equal(t, []string{"PG_PWD=s3cr3t"}, out)
	})

	t.Run("missing reference hard-fails", func(t *testing.T) {
		in := []string{"X=se://does-not-exist"}
		out, err := resolveEnv(t.Context(), mock, mustParseEnv(t, in))
		require.ErrorIs(t, err, secrets.ErrNotFound)
		assert.Nil(t, out)
		assert.ErrorContains(t, err, "resolving X")
	})

	t.Run("multiple refs resolved in order", func(t *testing.T) {
		in := []string{
			"A=se://gh-token",
			"B=plain",
			"C=se://myapp/postgres/password",
		}
		out, err := resolveEnv(t.Context(), mock, mustParseEnv(t, in))
		require.NoError(t, err)
		assert.Equal(t, []string{
			"A=ghp_abc123",
			"B=plain",
			"C=s3cr3t",
		}, out)
	})
}

func writeEnvFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "env")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

func TestMergeEnv(t *testing.T) {
	t.Parallel()

	t.Run("no files returns sorted process env", func(t *testing.T) {
		out, err := mergeEnv([]string{"B=2", "A=1"}, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"A=1", "B=2"}, out)
	})

	t.Run("file overrides process env", func(t *testing.T) {
		f := writeEnvFile(t, "A=from-file\nC=new\n")
		out, err := mergeEnv([]string{"A=from-process", "B=keep"}, []string{f}, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"A=from-file", "B=keep", "C=new"}, out)
	})

	t.Run("later file overrides earlier file", func(t *testing.T) {
		f1 := writeEnvFile(t, "A=from-file-1\n")
		f2 := writeEnvFile(t, "A=from-file-2\n")
		out, err := mergeEnv(nil, []string{f1, f2}, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{"A=from-file-2"}, out)
	})

	t.Run("comments and quoted values", func(t *testing.T) {
		f := writeEnvFile(t, "# this is a comment\nGREETING=\"hello world\"\nQUOTED='no $expand'\n")
		out, err := mergeEnv(nil, []string{f}, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"GREETING=hello world",
			"QUOTED=no $expand",
		}, out)
	})

	t.Run("missing file returns error and does not partially apply", func(t *testing.T) {
		f := writeEnvFile(t, "A=present\n")
		out, err := mergeEnv([]string{"B=keep"}, []string{f, "/does/not/exist/.env"}, nil)
		require.Error(t, err)
		assert.Nil(t, out)
		assert.Contains(t, err.Error(), "/does/not/exist/.env")
	})

	t.Run("--env overrides files and the process env", func(t *testing.T) {
		f := writeEnvFile(t, "A=from-file\nB=from-file\n")
		out, err := mergeEnv([]string{"A=from-process", "C=keep"}, []string{f}, []string{"A=from-flag", "D=new"})
		require.NoError(t, err)
		assert.Equal(t, []string{"A=from-flag", "B=from-file", "C=keep", "D=new"}, out)
	})

	t.Run("later --env overrides earlier --env", func(t *testing.T) {
		out, err := mergeEnv(nil, nil, []string{"A=1", "A=2"})
		require.NoError(t, err)
		assert.Equal(t, []string{"A=2"}, out)
	})

	t.Run("--env splits at the first = and allows an empty value", func(t *testing.T) {
		out, err := mergeEnv(nil, nil, []string{"CHECK=KEY=WANT", "EMPTY="})
		require.NoError(t, err)
		assert.Equal(t, []string{"CHECK=KEY=WANT", "EMPTY="}, out)
	})

	t.Run("--env without KEY=VALUE is rejected", func(t *testing.T) {
		for _, bad := range []string{"NOVALUE", "=value", ""} {
			out, err := mergeEnv([]string{"B=keep"}, nil, []string{bad})
			require.Error(t, err, bad)
			assert.Nil(t, out)
			assert.ErrorContains(t, err, "expected KEY=VALUE")
		}
	})

	t.Run("preserves se:// values for downstream parseEnv", func(t *testing.T) {
		f := writeEnvFile(t, "SE_TOKEN=se://gh-token\nPLAIN=v\n")
		out, err := mergeEnv(nil, []string{f}, []string{"PG_PWD=se://*/postgres/password"})
		require.NoError(t, err)
		assert.Equal(t, []string{"PG_PWD=se://*/postgres/password", "PLAIN=v", "SE_TOKEN=se://gh-token"}, out)
	})
}

func TestRunCommandOptions(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		options []ClientOption
		wantErr string
	}{
		{name: "defaults"},
		{
			name: "explicit options",
			options: []ClientOption{
				WithSocketPath("/tmp/secrets-engine.sock"),
				WithTimeout(time.Second),
				WithResponseTimeout(time.Second),
			},
		},
		{
			name:    "zero disables timeouts",
			options: []ClientOption{WithTimeout(0), WithResponseTimeout(0)},
		},
		{
			name:    "empty socket path",
			options: []ClientOption{WithSocketPath("")},
			wantErr: "no path provided",
		},
		{
			name:    "negative request timeout",
			options: []ClientOption{WithTimeout(-time.Second)},
			wantErr: "request timeout duration cannot be negative",
		},
		{
			name:    "negative response timeout",
			options: []ClientOption{WithResponseTimeout(-time.Second)},
			wantErr: "response timeout duration cannot be negative",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, err := RunCommand(tt.options...)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				assert.Nil(t, cmd)
				return
			}
			require.NoError(t, err)
			assert.NotNil(t, cmd)
		})
	}

	t.Run("stops at the first option error", func(t *testing.T) {
		t.Parallel()
		optionErr := errors.New("invalid option")
		laterOptionCalled := false
		cmd, err := RunCommand(
			func(*clientOpts) error { return optionErr },
			func(*clientOpts) error {
				laterOptionCalled = true
				return nil
			},
		)
		require.ErrorIs(t, err, optionErr)
		assert.Nil(t, cmd)
		assert.False(t, laterOptionCalled)
	})
}

func TestRunCommand(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)

	t.Run("no command given returns arg error", func(t *testing.T) {
		cmd, err := RunCommand()
		require.NoError(t, err)
		cmd.SetArgs([]string{})
		cmd.SetContext(t.Context())
		cmd.SetOut(testWriter{t})
		cmd.SetErr(testWriter{t})
		err = cmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires at least 1 arg")
	})

	t.Run("forwards child exit code", func(t *testing.T) {
		// Spawn a wrapper subprocess that runs RunCommand internally. The
		// wrapper execs a grandchild (this test binary in helper mode) that
		// exits with code 42. The wrapper's env contains no se:// references,
		// so RunCommand never contacts the daemon. RunCommand calls
		// os.Exit(42) on the ExitError, so the wrapper process itself exits
		// 42, which we observe via exec.ExitError.
		sub := exec.CommandContext(t.Context(), exe)
		sub.Env = append(os.Environ(),
			helperWrapperEnv+"=1",
			helperActiveEnv+"=1",
			helperExitEnv+"=42",
		)
		err := sub.Run()
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr), "expected ExitError, got %v", err)
		assert.Equal(t, 42, exitErr.ExitCode())
	})

	t.Run("preflight ping fails fast on a dead socket", func(t *testing.T) {
		sub := exec.CommandContext(t.Context(), exe)
		sub.Env = append(os.Environ(),
			helperWrapperEnv+"=1",
			helperActiveEnv+"=1",
			helperExitEnv+"=0",
			helperSocketEnv+"="+filepath.Join(t.TempDir(), "dead.sock"),
		)
		var stderr bytes.Buffer
		sub.Stderr = &stderr
		err := sub.Run()
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr), "expected ExitError, got %v", err)
		assert.Equal(t, 2, exitErr.ExitCode())
		assert.Contains(t, stderr.String(), "preflight ping")
	})

	t.Run("authorizes every reference before resolving", func(t *testing.T) {
		engine := &mockEngine{allow: true, store: map[secrets.ID]string{
			secrets.MustParseID("gh-token"): "ghp_abc123",
		}}
		// The child is this binary in leaf mode: it exits 3 unless SE_TOKEN
		// arrives resolved. Files override the process env, so the env-file
		// drives the child without touching the test process.
		envFile := writeEnvFile(t, "SE_TOKEN=se://gh-token\n"+
			helperActiveEnv+"=1\n"+
			helperCheckEnv+"=SE_TOKEN=ghp_abc123\n")
		cmd, err := RunCommand(WithTimeout(time.Second), WithSocketPath(engine.serve(t)))
		require.NoError(t, err)
		cmd.SetArgs([]string{"--env-file", envFile, exe})
		cmd.SetContext(t.Context())
		cmd.SetOut(testWriter{t})
		cmd.SetErr(testWriter{t})
		require.NoError(t, cmd.Execute())
		assert.Equal(t, []string{"authorize gh-token", "resolve gh-token"}, engine.recorded())
	})

	t.Run("resolves references set with --env", func(t *testing.T) {
		engine := &mockEngine{allow: true, store: map[secrets.ID]string{
			secrets.MustParseID("gh-token"): "ghp_abc123",
		}}
		// The env-file plants a dangling reference; --env must win over it.
		envFile := writeEnvFile(t, "SE_TOKEN=se://does-not-exist\n")
		cmd, err := RunCommand(WithTimeout(time.Second), WithSocketPath(engine.serve(t)))
		require.NoError(t, err)
		cmd.SetArgs([]string{
			"--env-file", envFile,
			"-e", "SE_TOKEN=se://gh-token",
			"-e", helperActiveEnv + "=1",
			"--env", helperCheckEnv + "=SE_TOKEN=ghp_abc123",
			exe,
		})
		cmd.SetContext(t.Context())
		cmd.SetOut(testWriter{t})
		cmd.SetErr(testWriter{t})
		require.NoError(t, cmd.Execute())
		assert.Equal(t, []string{"authorize gh-token", "resolve gh-token"}, engine.recorded())
	})

	t.Run("a malformed --env fails before contacting the engine", func(t *testing.T) {
		engine := &mockEngine{allow: true}
		cmd, err := RunCommand(WithTimeout(time.Second), WithSocketPath(engine.serve(t)))
		require.NoError(t, err)
		cmd.SetArgs([]string{"-e", "NOVALUE", exe})
		cmd.SetContext(t.Context())
		cmd.SetOut(testWriter{t})
		cmd.SetErr(testWriter{t})
		err = cmd.Execute()
		require.ErrorContains(t, err, `invalid --env "NOVALUE": expected KEY=VALUE`)
		assert.Empty(t, engine.recorded())
	})

	t.Run("a denied authorization stops before resolving", func(t *testing.T) {
		engine := &mockEngine{store: map[secrets.ID]string{
			secrets.MustParseID("gh-token"): "ghp_abc123",
		}}
		envFile := writeEnvFile(t, "SE_TOKEN=se://gh-token\n"+helperActiveEnv+"=1\n")
		cmd, err := RunCommand(WithTimeout(time.Second), WithSocketPath(engine.serve(t)))
		require.NoError(t, err)
		cmd.SetArgs([]string{"--env-file", envFile, exe})
		cmd.SetContext(t.Context())
		cmd.SetOut(testWriter{t})
		cmd.SetErr(testWriter{t})
		err = cmd.Execute()
		require.ErrorIs(t, err, client.ErrAccessDenied)
		assert.ErrorContains(t, err, "authorizing: access denied")
		assert.Equal(t, []string{"authorize gh-token"}, engine.recorded())
	})

	t.Run("forwards SIGINT and exits 130", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("SIGINT cross-process semantics differ on Windows")
		}

		sub := exec.CommandContext(t.Context(), exe)
		sub.Env = append(os.Environ(),
			helperWrapperEnv+"=1",
			helperActiveEnv+"=1",
			helperSleepEnv+"=1",
		)
		stderr, err := sub.StderrPipe()
		require.NoError(t, err)
		require.NoError(t, sub.Start())

		waitForReady(t, stderr)

		require.NoError(t, sub.Process.Signal(syscall.SIGINT))

		err = sub.Wait()
		var exitErr *exec.ExitError
		require.True(t, errors.As(err, &exitErr), "expected ExitError, got %v", err)
		assert.Equal(t, 130, exitErr.ExitCode())
	})
}

func waitForReady(t *testing.T, r io.Reader) {
	t.Helper()
	scanner := bufio.NewScanner(r)
	done := make(chan bool, 1)
	go func() {
		for scanner.Scan() {
			if scanner.Text() == "READY" {
				done <- true
				return
			}
		}
		done <- false
	}()
	select {
	case ok := <-done:
		require.True(t, ok, "subprocess closed stderr before printing READY")
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for READY from subprocess")
	}
	// Drain remaining stderr in the background so the pipe never blocks.
	go func() { _, _ = io.Copy(io.Discard, r) }()
}

type mockEngine struct {
	allow bool
	store map[secrets.ID]string

	mu    sync.Mutex
	calls []string
}

func (e *mockEngine) Authorize(_ context.Context, patterns ...secrets.Pattern) (client.AuthorizeResponse, error) {
	names := make([]string, 0, len(patterns))
	for _, p := range patterns {
		names = append(names, p.String())
	}
	e.record("authorize " + strings.Join(names, ","))
	return client.AuthorizeResponse{Allow: e.allow}, nil
}

func (e *mockEngine) GetSecrets(ctx context.Context, pattern secrets.Pattern) ([]secrets.Envelope, error) {
	e.record("resolve " + pattern.String())
	return mockResolver{Store: e.store}.GetSecrets(ctx, pattern)
}

func (e *mockEngine) record(call string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, call)
}

func (e *mockEngine) recorded() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.calls)
}

func (e *mockEngine) serve(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(resolverv1rpc.NewAuthorizerServiceHandler(resolver.NewAuthorizerHandler(e)))
	mux.Handle(resolverv1rpc.NewResolverServiceHandler(resolver.NewResolverHandler(e)))
	socket := rand.Text() + ".sock"
	ln, err := net.Listen("unix", socket)
	require.NoError(t, err)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return socket
}

type pingClient struct {
	mockResolver
	ping func(context.Context) (client.DaemonVersion, error)
}

func (p pingClient) Version(ctx context.Context) (client.DaemonVersion, error) {
	return p.ping(ctx)
}

func (p pingClient) Authorize(context.Context, ...secrets.Pattern) (client.AuthorizeResponse, error) {
	return client.AuthorizeResponse{Allow: true}, nil
}

func (pingClient) HubAuth(...dockerhub.Option) dockerhub.ClientAuth {
	return nil
}

func TestPreflightPing(t *testing.T) {
	t.Parallel()

	t.Run("passes when the engine responds", func(t *testing.T) {
		t.Parallel()
		c := pingClient{ping: func(_ context.Context) (client.DaemonVersion, error) {
			return client.DaemonVersion{}, nil
		}}
		require.NoError(t, preflightPing(t.Context(), c, time.Second))
	})

	t.Run("fails when the engine is not running", func(t *testing.T) {
		t.Parallel()
		engineErr := &client.ConnectError{Reason: client.ReasonNotRunning, Err: errors.New("connection refused")}
		c := pingClient{ping: func(_ context.Context) (client.DaemonVersion, error) {
			return client.DaemonVersion{}, engineErr
		}}
		err := preflightPing(t.Context(), c, time.Second)
		require.Error(t, err)
		assert.ErrorContains(t, err, "preflight ping")
		assert.ErrorIs(t, err, engineErr)
		assert.ErrorIs(t, err, client.ErrSecretsEngineNotRunning)
	})

	t.Run("passes through engine errors that are not connection failures", func(t *testing.T) {
		t.Parallel()
		engineErr := errors.New("unimplemented")
		c := pingClient{ping: func(_ context.Context) (client.DaemonVersion, error) {
			return client.DaemonVersion{}, engineErr
		}}
		err := preflightPing(t.Context(), c, time.Second)
		require.ErrorIs(t, err, engineErr)
		_, ok := errors.AsType[*client.ConnectError](err)
		assert.False(t, ok)
	})

	t.Run("gives up after the timeout when the engine hangs", func(t *testing.T) {
		t.Parallel()
		c := pingClient{ping: func(ctx context.Context) (client.DaemonVersion, error) {
			<-ctx.Done()
			return client.DaemonVersion{}, ctx.Err()
		}}
		// Watchdog: if preflightPing loses its own deadline, the elapsed
		// assertion fails instead of the package hanging.
		watchdogCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		err := preflightPing(watchdogCtx, c, 50*time.Millisecond)
		require.Error(t, err)
		require.Less(t, time.Since(start), 2*time.Second)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.ErrorIs(t, err, client.ErrSecretsEngineTimeout)
	})

	t.Run("does not report an engine timeout when the caller's deadline fires first", func(t *testing.T) {
		t.Parallel()
		c := pingClient{ping: func(ctx context.Context) (client.DaemonVersion, error) {
			<-ctx.Done()
			return client.DaemonVersion{}, ctx.Err()
		}}
		callerCtx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := preflightPing(callerCtx, c, 5*time.Second)
		require.Error(t, err)
		require.Less(t, time.Since(start), 2*time.Second)
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.NotErrorIs(t, err, client.ErrSecretsEngineTimeout)
		_, ok := errors.AsType[*client.ConnectError](err)
		assert.False(t, ok)
	})
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}
