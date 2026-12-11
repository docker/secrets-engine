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
	"github.com/spf13/cobra"
)

func PluginsCommand(pluginDir string) (*cobra.Command, error) {
	install, err := InstallCommand(pluginDir)
	if err != nil {
		return nil, err
	}
	uninstall, err := UninstallCommand(pluginDir)
	if err != nil {
		return nil, err
	}
	cmd := &cobra.Command{
		Use:   "plugins",
		Short: "Manage secrets engine plugins.",
		Args:  cobra.NoArgs,
	}
	cmd.AddCommand(install, uninstall)
	return cmd, nil
}
