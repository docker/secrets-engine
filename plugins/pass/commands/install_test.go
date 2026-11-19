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
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	noopPlugin       = "noopplugin"
	noopPluginModule = "github.com/docker/secrets-engine/plugins/pass"
	toolMain         = "package main\n\nfunc main() {}\n"
)

func TestInstallCommandOptions(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{"", "plugins", "./plugins"} {
		_, err := InstallCommand(dir)
		assert.ErrorContains(t, err, "absolute path", dir)
	}
	cmd, err := InstallCommand(t.TempDir())
	require.NoError(t, err)
	assert.Equal(t, "install", cmd.Name())
}

func TestParseBuildTarget(t *testing.T) {
	t.Parallel()
	wd, err := os.Getwd()
	require.NoError(t, err)
	dir := t.TempDir()
	file := filepath.Join(dir, "main.go")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	tests := []struct {
		name string
		arg  string
		want buildTarget
	}{
		{"absolute directory", dir, buildTarget{dir: dir, pkg: "."}},
		{"current directory", ".", buildTarget{dir: wd, pkg: "."}},
		{"relative directory", "./internal", buildTarget{dir: filepath.Join(wd, "internal"), pkg: "."}},
		{"package path", "example.com/acme/plugin", buildTarget{pkg: "example.com/acme/plugin@latest"}},
		{"package path with version", "example.com/acme/plugin@v1.2.0", buildTarget{pkg: "example.com/acme/plugin@v1.2.0"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseBuildTarget(tc.arg)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("missing directory", func(t *testing.T) {
		_, err := parseBuildTarget(filepath.Join(dir, "missing"))
		assert.ErrorIs(t, err, fs.ErrNotExist)
	})
	t.Run("file", func(t *testing.T) {
		_, err := parseBuildTarget(file)
		assert.ErrorContains(t, err, "not a directory")
	})
	t.Run("pattern", func(t *testing.T) {
		for _, arg := range []string{"./...", "example.com/acme/...", "example.com/acme/...@latest"} {
			_, err := parseBuildTarget(arg)
			assert.ErrorContains(t, err, "patterns are not supported", arg)
		}
	})
	t.Run("flag", func(t *testing.T) {
		for _, arg := range []string{"-toolexec=/tmp/tool", "--", "-"} {
			_, err := parseBuildTarget(arg)
			assert.ErrorContains(t, err, "not a package path or a directory", arg)
		}
	})
	t.Run("directory without a leading dot", func(t *testing.T) {
		for _, arg := range []string{"internal", "plugins/acme", "acme@latest"} {
			_, err := parseBuildTarget(arg)
			assert.ErrorContains(t, err, arg+" is not a package path; for a local directory, write ."+string(filepath.Separator)+arg, arg)
		}
	})
}

func TestUsesPluginSDK(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		info debug.BuildInfo
		want bool
	}{
		{"main module", debug.BuildInfo{Main: debug.Module{Path: pluginSDKModule}}, true},
		{"dependency", debug.BuildInfo{Deps: []*debug.Module{{Path: "example.com/other"}, {Path: pluginSDKModule, Version: "v0.3.4"}}}, true},
		{"replaced dependency", debug.BuildInfo{Deps: []*debug.Module{{Path: pluginSDKModule, Replace: &debug.Module{Path: "../plugin"}}}}, true},
		{"unrelated", debug.BuildInfo{Main: debug.Module{Path: "example.com/tool"}, Deps: []*debug.Module{{Path: "example.com/other"}}}, false},
		{"longer module path", debug.BuildInfo{Deps: []*debug.Module{{Path: pluginSDKModule + "s/pass"}}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, usesPluginSDK(&tc.info))
		})
	}
}

func TestBuildEnv(t *testing.T) {
	t.Parallel()
	got := buildEnv([]string{
		"PATH=/usr/bin",
		"HOME=/home/acme",
		"GOPROXY=off",
		"GOFLAGS=-mod=mod",
		"CGO_ENABLED=0",
		"GIT_SSH_COMMAND=ssh -i key",
		"https_proxy=http://proxy:3128",
		"Path=C:\\Go\\bin",
		"GOOS=plan9",
		"GOARCH=386",
		"GOBIN=/elsewhere",
		"GOOGLE_API_KEY=secret",
		"DB_PASSWORD=secret",
		"=C:=C:\\",
		"",
	})
	assert.Equal(t, []string{
		"PATH=/usr/bin",
		"HOME=/home/acme",
		"GOPROXY=off",
		"GOFLAGS=-mod=mod",
		"CGO_ENABLED=0",
		"GIT_SSH_COMMAND=ssh -i key",
		"https_proxy=http://proxy:3128",
		"Path=C:\\Go\\bin",
	}, got)
}

func TestCheckPluginName(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "acme", "acme-plugin.v2"} {
		assert.NoError(t, checkPluginName(name), name)
	}
	for _, name := range []string{".", "..", "/", "dir/acme", "/acme", "acme/"} {
		assert.ErrorContains(t, checkPluginName(name), "invalid --name", name)
	}
}

func TestInstallCommand(t *testing.T) {
	plugin := noopPluginSource(t)
	binary := withExeSuffix(noopPlugin)

	t.Run("installs the plugin", func(t *testing.T) {
		pluginDir := t.TempDir()
		out, err := install(t, pluginDir, plugin)
		require.NoError(t, err, out)
		assert.Equal(t, []string{binary}, dirNames(t, pluginDir))
		assert.Contains(t, out, "Installed "+binary+" ("+noopPluginModule+" ")
		assert.Contains(t, out, " to "+filepath.Join(pluginDir, binary)+"\nRestart the secrets engine to load it.\n")
	})
	t.Run("--name renames the plugin", func(t *testing.T) {
		pluginDir := t.TempDir()
		out, err := install(t, pluginDir, plugin, "--name", "acme")
		require.NoError(t, err, out)
		assert.Equal(t, []string{withExeSuffix("acme")}, dirNames(t, pluginDir))
	})
	t.Run("replaces an existing plugin", func(t *testing.T) {
		pluginDir := t.TempDir()
		installed := filepath.Join(pluginDir, binary)
		require.NoError(t, os.WriteFile(installed, []byte("old"), 0o600))
		out, err := install(t, pluginDir, plugin)
		require.NoError(t, err, out)
		fi, err := os.Stat(installed)
		require.NoError(t, err)
		assert.Greater(t, fi.Size(), int64(len("old")))
		assert.Equal(t, []string{binary}, dirNames(t, pluginDir))
	})
	t.Run("builds for the host despite GOOS and GOARCH", func(t *testing.T) {
		t.Setenv("GOOS", "plan9")
		t.Setenv("GOARCH", "386")
		pluginDir := t.TempDir()
		out, err := install(t, pluginDir, plugin)
		require.NoError(t, err, out)
		assert.Equal(t, []string{binary}, dirNames(t, pluginDir))
	})
	t.Run("builds for the host despite GOOS and GOARCH saved with go env -w", func(t *testing.T) {
		goenv := filepath.Join(t.TempDir(), "env")
		require.NoError(t, os.WriteFile(goenv, []byte("GOOS=plan9\nGOARCH=386\n"), 0o600))
		t.Setenv("GOENV", goenv)
		pluginDir := t.TempDir()
		out, err := install(t, pluginDir, plugin)
		require.NoError(t, err, out)
		assert.Equal(t, []string{binary}, dirNames(t, pluginDir))
	})
}

func TestInstallCommandConfirmation(t *testing.T) {
	plugin := noopPluginSource(t)
	binary := withExeSuffix(noopPlugin)
	goPath, err := exec.LookPath("go")
	require.NoError(t, err)
	source, err := filepath.Abs(plugin)
	require.NoError(t, err)

	t.Run("shows what it will install", func(t *testing.T) {
		pluginDir := t.TempDir()
		out, err := installWithAnswer(t, pluginDir, "n\n", plugin, "--name", "acme")
		require.ErrorIs(t, err, errInstallCancelled, out)
		assert.Contains(t, out, ""+
			"Toolchain:        go ("+goPath+")\n"+
			"Package:          "+plugin+" ("+source+")\n"+
			"Plugin name:      "+withExeSuffix("acme")+"\n"+
			"Plugin directory: "+pluginDir+"\n"+
			"\nInstall? [y/N] ")
		assert.Empty(t, dirNames(t, pluginDir))
	})
	t.Run("installs after a yes", func(t *testing.T) {
		for _, answer := range []string{"y\n", "Y\n", " yes \n", "y"} {
			pluginDir := t.TempDir()
			out, err := installWithAnswer(t, pluginDir, answer, plugin)
			require.NoError(t, err, out)
			assert.Equal(t, []string{binary}, dirNames(t, pluginDir), answer)
		}
	})
	t.Run("anything else cancels", func(t *testing.T) {
		for _, answer := range []string{"\n", "n\n", "no\n", "yess\n"} {
			pluginDir := t.TempDir()
			out, err := installWithAnswer(t, pluginDir, answer, plugin)
			require.ErrorIs(t, err, errInstallCancelled, out)
			assert.Empty(t, dirNames(t, pluginDir), answer)
		}
	})
	t.Run("closed stdin asks for --yes", func(t *testing.T) {
		pluginDir := t.TempDir()
		out, err := installWithAnswer(t, pluginDir, "", plugin)
		require.ErrorIs(t, err, errNoConfirmation, out)
		assert.Empty(t, dirNames(t, pluginDir))
	})
}

func TestInstallSummary(t *testing.T) {
	t.Parallel()
	got := installSummary("/usr/local/go/bin/go", buildTarget{pkg: "example.com/acme/plugin@latest"}, "example.com/acme/plugin", installOpts{pluginDir: "/plugins"})
	assert.Equal(t, ""+
		"Toolchain:        go (/usr/local/go/bin/go)\n"+
		"Package:          example.com/acme/plugin@latest\n"+
		"Plugin directory: /plugins\n", got)

	assert.Equal(t, "/src/acme", buildTarget{dir: "/src/acme", pkg: "."}.describe("/src/acme"))
	assert.Equal(t, "./acme (/src/acme)", buildTarget{dir: "/src/acme", pkg: "."}.describe("./acme"))
}

func TestInstallCommandPluginDir(t *testing.T) {
	t.Parallel()
	source := t.TempDir()

	missing := filepath.Join(t.TempDir(), "plugins")
	out, err := install(t, missing, source)
	assert.EqualError(t, err, "plugin directory "+missing+" does not exist", out)
	assert.NoDirExists(t, missing)

	file := filepath.Join(t.TempDir(), "plugins")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	out, err = install(t, file, source)
	assert.EqualError(t, err, "plugin directory "+file+" is not a directory", out)
}

func TestInstallCommandErrors(t *testing.T) {
	plugin := noopPluginSource(t)

	tests := []struct {
		name    string
		source  func(t *testing.T) string
		args    []string
		wantErr string
		wantOut string
	}{
		{
			name:    "rejects an invalid --name before building",
			source:  func(*testing.T) string { return filepath.Join(plugin, "missing") },
			args:    []string{"--name", "dir/acme"},
			wantErr: "invalid --name",
		},
		{
			name: "go not on PATH",
			source: func(t *testing.T) string {
				t.Setenv("PATH", t.TempDir())
				return plugin
			},
			wantErr: "the Go toolchain is required to build plugins",
		},
		{
			name:    "compile error",
			source:  func(t *testing.T) string { return writeModule(t, "package main\n\nfunc main() { missing() }\n") },
			wantErr: "building ",
			wantOut: "undefined: missing",
		},
		{
			name:    "library package",
			source:  func(t *testing.T) string { return writeModule(t, "package tool\n") },
			wantErr: "is not a main package",
		},
		{
			name:    "binary without the plugin SDK",
			source:  func(t *testing.T) string { return writeModule(t, toolMain) },
			wantErr: "is not a secrets engine plugin",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pluginDir := t.TempDir()
			out, err := install(t, pluginDir, append([]string{tc.source(t)}, tc.args...)...)
			assert.ErrorContains(t, err, tc.wantErr, out)
			assert.Contains(t, out, tc.wantOut)
			assert.NotContains(t, out, "sudo env")
			assert.Empty(t, dirNames(t, pluginDir))
		})
	}
}

func TestWithPermissionHint(t *testing.T) {
	t.Parallel()
	denied := &fs.PathError{Op: "remove", Path: "plugin", Err: fs.ErrPermission}
	want := denied.Error() + "\n\n" + escalationHint
	if escalated() {
		want = denied.Error()
	}
	got := withPermissionHint(denied, escalationHint)
	require.ErrorIs(t, got, fs.ErrPermission)
	assert.EqualError(t, got, want)
	assert.Equal(t, fs.ErrNotExist, withPermissionHint(fs.ErrNotExist, escalationHint))
}

func noopPluginSource(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not on PATH")
	}
	t.Setenv("GOFLAGS", "-buildvcs=false")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOPROXY", "off")
	t.Setenv("SUDO_UID", "")
	return "." + string(filepath.Separator) + filepath.Join("testdata", noopPlugin)
}

func install(t *testing.T, pluginDir string, args ...string) (string, error) {
	t.Helper()
	return execute(t, newInstallCommand(installOpts{pluginDir: pluginDir}), nil, append([]string{"--yes"}, args...)...)
}

func installWithAnswer(t *testing.T, pluginDir, answer string, args ...string) (string, error) {
	t.Helper()
	return executeWithStdin(t, newInstallCommand(installOpts{pluginDir: pluginDir}), nil, answer, args...)
}

func writeModule(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/acme/tool\n\ngo 1.21\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600))
	return dir
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}
