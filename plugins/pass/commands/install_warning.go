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
	"fmt"
	"io"
	"os"

	"github.com/charmbracelet/x/term"

	"github.com/docker/secrets-engine/plugins/pass/commands/internal/prompt"
)

const (
	ansiBoldYellow = "\x1b[1;33m"
	ansiYellow     = "\x1b[33m"
	ansiReset      = "\x1b[0m"
)

func untrustedWarning(pkg string, color bool) string {
	title := "WARNING: untrusted code can run on your machine."
	body := pkg + " is not verified by Docker. Once installed, the secrets engine runs it with your user's permissions.\n" +
		"Audit its source before you install it."
	if color {
		title = ansiBoldYellow + title + ansiReset
		body = ansiYellow + body + ansiReset
	}
	return title + "\n" + body + "\n\n"
}

func warnUntrusted(w io.Writer, pkg string) error {
	_, err := fmt.Fprint(w, untrustedWarning(pkg, colorEnabled(w)))
	return err
}

func colorEnabled(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := prompt.UnwrapFile(w)
	return ok && term.IsTerminal(f.Fd())
}
