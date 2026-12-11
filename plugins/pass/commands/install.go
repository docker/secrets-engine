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
	"bufio"
	"context"
	"debug/buildinfo"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

const pluginSDKModule = "github.com/docker/secrets-engine/plugin"

const interruptGrace = 10 * time.Millisecond

var (
	errInstallCancelled = errors.New("installation cancelled")
	errNoConfirmation   = errors.New("no confirmation on stdin: pass --yes to install without a prompt")
)

//go:embed install_example.md
var installExample string

//go:embed install_long.md
var installLong string

type installOpts struct {
	pluginDir string
	name      string
	yes       bool
}

// InstallCommand builds a plugin from Go source and installs it into
// pluginDir, the directory the secrets engine launches plugins from. The
// engine scans that directory only at startup and takes each file name as the
// plugin name.
func InstallCommand(pluginDir string) (*cobra.Command, error) {
	if !filepath.IsAbs(pluginDir) {
		return nil, fmt.Errorf("plugin directory must be an absolute path, got %q", pluginDir)
	}
	return newInstallCommand(installOpts{pluginDir: pluginDir}), nil
}

func newInstallCommand(opts installOpts) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "install PACKAGE",
		Short:   "Build a plugin from Go source and install it into the plugin directory.",
		Long:    strings.Trim(installLong, "\n"),
		Example: strings.Trim(installExample, "\n"),
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInstall(cmd, opts, args[0])
		},
	}
	cmd.Flags().StringVar(&opts.name, "name", "", "Install the plugin as `NAME` instead of the binary's default name.")
	cmd.Flags().BoolVarP(&opts.yes, "yes", "y", false, "Install without asking for confirmation.")
	return cmd
}

func runInstall(cmd *cobra.Command, opts installOpts, arg string) error {
	if err := checkPluginName(opts.name); err != nil {
		return err
	}
	target, err := parseBuildTarget(arg)
	if err != nil {
		return err
	}
	if err := checkPluginDir(opts.pluginDir); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stage, err := os.MkdirTemp(opts.pluginDir, ".install-*")
	if errors.Is(err, fs.ErrPermission) {
		err = fmt.Errorf("installing to %s: %w", opts.pluginDir, fs.ErrPermission)
	}
	if err != nil {
		return withPermissionHint(err, installEscalationHint(cmd.CommandPath()))
	}
	defer func() { _ = os.RemoveAll(stage) }()

	goPath, err := lookGo(cmd.CommandPath())
	if err != nil {
		return err
	}
	if err := warnUntrusted(cmd.ErrOrStderr(), target.describe(arg)); err != nil {
		return err
	}
	if !opts.yes {
		if err := confirmInstall(ctx, cmd, installSummary(goPath, target, arg, opts)); err != nil {
			return err
		}
	}

	staged, info, err := buildPlugin(ctx, cmd, goPath, target, arg, stage, opts.name)
	if err != nil {
		return err
	}
	name := filepath.Base(staged)
	dst := filepath.Join(opts.pluginDir, name)
	if err := withBusyHint(os.Rename(staged, dst)); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed %s (%s %s, %s) to %s\nRestart the secrets engine to load it.\n",
		name, info.Main.Path, info.Main.Version, info.GoVersion, dst)
	return err
}

func buildPlugin(ctx context.Context, cmd *cobra.Command, goPath string, target buildTarget, arg, stage, name string) (string, *buildinfo.BuildInfo, error) {
	gobin, err := os.MkdirTemp("", "docker-pass-install-*")
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = os.RemoveAll(gobin) }()

	if err := goInstall(ctx, cmd, goPath, target, gobin); err != nil {
		return "", nil, fmt.Errorf("building %s: %w", arg, err)
	}
	built, err := os.ReadDir(gobin)
	if err != nil {
		return "", nil, err
	}
	if len(built) == 0 {
		return "", nil, fmt.Errorf("%s is not a main package: go install produced no binary", arg)
	}
	staged := filepath.Join(stage, pluginFileName(name, built[0].Name()))
	if err := copyExecutable(filepath.Join(gobin, built[0].Name()), staged); err != nil {
		return "", nil, err
	}
	info, err := buildinfo.ReadFile(staged)
	if err != nil {
		return "", nil, fmt.Errorf("reading build info of %s: %w", arg, err)
	}
	if !usesPluginSDK(info) {
		return "", nil, fmt.Errorf("%s is not a secrets engine plugin: it does not use %s", arg, pluginSDKModule)
	}
	return staged, info, nil
}

func withPermissionHint(err error, hint string) error {
	if errors.Is(err, fs.ErrPermission) && !escalated() {
		return fmt.Errorf("%w\n\n%s", err, hint)
	}
	return err
}

func checkPluginDir(dir string) error {
	fi, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("plugin directory %s does not exist", dir)
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("plugin directory %s is not a directory", dir)
	}
	return nil
}

func lookGo(command string) (string, error) {
	path, err := exec.LookPath("go")
	if errors.Is(err, exec.ErrNotFound) {
		err = fmt.Errorf("the Go toolchain is required to build plugins: %w", err)
		if hint := goNotFoundHint(command); hint != "" {
			err = fmt.Errorf("%w\n\n%s", err, hint)
		}
	}
	return path, err
}

func installSummary(goPath string, target buildTarget, arg string, opts installOpts) string {
	rows := [][2]string{
		{"Toolchain", "go (" + goPath + ")"},
		{"Package", target.describe(arg)},
	}
	if opts.name != "" {
		rows = append(rows, [2]string{"Plugin name", withExeSuffix(opts.name)})
	}
	rows = append(rows, [2]string{"Plugin directory", opts.pluginDir})

	var b strings.Builder
	for _, row := range rows {
		fmt.Fprintf(&b, "%-18s%s\n", row[0]+":", row[1])
	}
	return b.String()
}

func confirmInstall(ctx context.Context, cmd *cobra.Command, summary string) error {
	if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "%s\nInstall? [y/N] ", summary); err != nil {
		return err
	}
	answer, err := readLine(ctx, cmd.InOrStdin())
	if errors.Is(err, io.EOF) {
		select {
		case <-ctx.Done():
		case <-time.After(interruptGrace):
			return errNoConfirmation
		}
	}
	if ctx.Err() != nil {
		return errInstallCancelled
	}
	if err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return nil
	}
	return errInstallCancelled
}

func readLine(ctx context.Context, r io.Reader) (string, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(r).ReadString('\n')
		if errors.Is(err, io.EOF) && line != "" {
			err = nil
		}
		done <- result{line: line, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", context.Cause(ctx)
	case res := <-done:
		return res.line, res.err
	}
}

type buildTarget struct {
	dir string
	pkg string
}

func (t buildTarget) describe(arg string) string {
	switch t.dir {
	case "":
		return t.pkg
	case arg:
		return t.dir
	}
	return arg + " (" + t.dir + ")"
}

func isLocalPath(arg string) bool {
	return filepath.IsAbs(arg) || strings.HasPrefix(arg, ".") ||
		strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, string(filepath.Separator))
}

func parseBuildTarget(arg string) (buildTarget, error) {
	if strings.HasPrefix(arg, "-") {
		return buildTarget{}, fmt.Errorf("%s: not a package path or a directory", arg)
	}
	if strings.Contains(arg, "...") {
		return buildTarget{}, fmt.Errorf("%s: patterns are not supported, name one main package", arg)
	}
	if !isLocalPath(arg) {
		if host, _, _ := strings.Cut(arg, "/"); !strings.Contains(host, ".") {
			return buildTarget{}, fmt.Errorf("%s is not a package path; for a local directory, write .%c%s", arg, filepath.Separator, arg)
		}
		if !strings.Contains(arg, "@") {
			arg += "@latest"
		}
		return buildTarget{pkg: arg}, nil
	}
	dir, err := filepath.Abs(arg)
	if err != nil {
		return buildTarget{}, err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return buildTarget{}, err
	}
	if !fi.IsDir() {
		return buildTarget{}, fmt.Errorf("%s: not a directory", arg)
	}
	return buildTarget{dir: dir, pkg: "."}, nil
}

func goInstall(ctx context.Context, cmd *cobra.Command, goPath string, target buildTarget, gobin string) error {
	goCmd := exec.CommandContext(ctx, goPath, "install", target.pkg)
	goCmd.Dir = target.dir
	// GOOS and GOARCH are set, not just dropped: go would otherwise read them
	// from the file that `go env -w` writes.
	goCmd.Env = append(buildEnv(os.Environ()), "GOBIN="+gobin, "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH)
	goCmd.Stdout = cmd.ErrOrStderr()
	goCmd.Stderr = cmd.ErrOrStderr()
	if err := deescalate(goCmd, gobin); err != nil {
		return err
	}
	return goCmd.Run()
}

var (
	buildEnvNames = []string{
		"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
		"USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
		"SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "PATHEXT", "COMSPEC",
		"CC", "CXX", "AR", "PKG_CONFIG",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"NETRC", "SSH_AUTH_SOCK", "SSH_ASKPASS", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
	}
	buildEnvPrefixes = []string{"GO", "CGO_", "GIT_"}
	buildEnvDropped  = []string{"GOOS", "GOARCH", "GOBIN"}
)

func buildEnv(environ []string) []string {
	var env []string
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		if isBuildEnv(strings.ToUpper(key)) {
			env = append(env, kv)
		}
	}
	return env
}

func isBuildEnv(key string) bool {
	if slices.Contains(buildEnvDropped, key) || strings.HasPrefix(key, "GOOGLE_") {
		return false
	}
	if slices.Contains(buildEnvNames, key) {
		return true
	}
	return slices.ContainsFunc(buildEnvPrefixes, func(prefix string) bool {
		return strings.HasPrefix(key, prefix)
	})
}

func usesPluginSDK(info *buildinfo.BuildInfo) bool {
	for _, dep := range info.Deps {
		if dep.Path == pluginSDKModule {
			return true
		}
	}
	return info.Main.Path == pluginSDKModule
}

func checkPluginName(name string) error {
	if name == "" || isFileName(name) {
		return nil
	}
	return fmt.Errorf("invalid --name %q: want a file name without a directory", name)
}

func isFileName(name string) bool {
	return name != "." && filepath.IsLocal(name) && name == filepath.Base(name)
}

func pluginFileName(name, built string) string {
	if name == "" {
		return built
	}
	return withExeSuffix(name)
}

func copyExecutable(src, dst string) error {
	// Copy rather than rename: os.Rename fails across filesystems (e.g. tmpfs
	// to ext4). src is the go install output in the system temp directory,
	// which is often tmpfs.
	if err := copyFile(src, dst); err != nil {
		return err
	}
	return os.Chmod(dst, 0o755)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
