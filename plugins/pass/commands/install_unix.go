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

//go:build !windows

package commands

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

const (
	escalationHint = "Rerun the command with sudo."
	sudoPathNote   = "sudo runs commands with its own PATH, which often leaves out the Go installation."
)

func sudoCommand(command string) string {
	return `    sudo env "PATH=$PATH" ` + command + " PACKAGE"
}

func installEscalationHint(command string) string {
	return escalationHint + " " + sudoPathNote + "\nTo keep your PATH:\n\n" + sudoCommand(command)
}

func goNotFoundHint(command string) string {
	if !underSudo() {
		return ""
	}
	return sudoPathNote + "\nIf Go is installed, rerun the command with your PATH:\n\n" + sudoCommand(command)
}

func escalated() bool {
	return os.Geteuid() == 0
}

func underSudo() bool {
	return escalated() && os.Getenv("SUDO_UID") != ""
}

func withExeSuffix(name string) string {
	return name
}

func withBusyHint(err error) error {
	return err
}

func withRemoveHint(err error, _ string) error {
	return withPermissionHint(err, escalationHint)
}

func deescalate(goCmd *exec.Cmd, gobin string) error {
	if !underSudo() {
		return nil
	}
	caller, err := user.LookupId(os.Getenv("SUDO_UID"))
	if err != nil {
		return fmt.Errorf("looking up the user who ran sudo: %w", err)
	}
	cred, err := callerCredential(caller)
	if err != nil {
		return err
	}
	if err := os.Lchown(gobin, int(cred.Uid), int(cred.Gid)); err != nil {
		return err
	}
	goCmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	goCmd.Env = append(goCmd.Env, "HOME="+caller.HomeDir, "USER="+caller.Username, "LOGNAME="+caller.Username)
	return nil
}

// callerCredential lists the caller's supplementary groups as well as the UID
// and primary GID. A credential without groups starts the child with none, and
// it then loses access to files the caller reaches through group membership.
func callerCredential(caller *user.User) (*syscall.Credential, error) {
	uid, err := parseID(caller.Uid)
	if err != nil {
		return nil, err
	}
	gid, err := parseID(caller.Gid)
	if err != nil {
		return nil, err
	}
	groupIDs, err := caller.GroupIds()
	if err != nil {
		return nil, fmt.Errorf("listing the groups of %s: %w", caller.Username, err)
	}
	groups := make([]uint32, 0, len(groupIDs))
	for _, s := range groupIDs {
		id, err := parseID(s)
		if err != nil {
			return nil, err
		}
		groups = append(groups, id)
	}
	return &syscall.Credential{Uid: uid, Gid: gid, Groups: groups}, nil
}

func parseID(s string) (uint32, error) {
	id, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, err
	}
	if id > math.MaxInt {
		return 0, fmt.Errorf("id %s is out of range", s)
	}
	return uint32(id), nil
}
