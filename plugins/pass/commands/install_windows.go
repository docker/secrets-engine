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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	escalationHint = "Rerun the command from an elevated terminal."
	busyHint       = "Windows cannot replace or delete a plugin that is running. Stop the secrets engine and retry."
)

func escalated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func installEscalationHint(string) string {
	return escalationHint
}

func goNotFoundHint(string) string {
	return ""
}

// withExeSuffix writes the suffix in lower case: the engine skips a file whose
// name does not end in exactly ".exe".
func withExeSuffix(name string) string {
	if ext := filepath.Ext(name); strings.EqualFold(ext, ".exe") {
		name = strings.TrimSuffix(name, ext)
	}
	return name + ".exe"
}

func withBusyHint(err error) error {
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return fmt.Errorf("%w\n\n%s", err, busyHint)
	}
	return err
}

func withRemoveHint(err error, dir string) error {
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, fs.ErrPermission) && writable(dir) {
		return fmt.Errorf("%w\n\n%s", err, busyHint)
	}
	return withPermissionHint(err, escalationHint)
}

func writable(dir string) bool {
	probe, err := os.MkdirTemp(dir, ".probe-*")
	if err != nil {
		return false
	}
	_ = os.Remove(probe)
	return true
}

// deescalate does nothing on Windows: from an elevated terminal the build runs
// elevated. The linked token cannot start a process, and the desktop shell's
// token needs CreateProcessWithTokenW, which os/exec does not use.
func deescalate(_ *exec.Cmd, _ string) error {
	return nil
}
