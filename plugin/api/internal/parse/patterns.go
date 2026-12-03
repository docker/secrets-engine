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

// Package parse converts request fields into domain types for the service
// handlers. Its errors carry rpc.CodeInvalidArgument.
package parse

import (
	"errors"
	"fmt"

	"github.com/docker/secrets-engine/plugin/rpc"
	"github.com/docker/secrets-engine/secrets"
)

// Patterns parses the patterns of a request. It requires at least one.
func Patterns(msgPatterns []string) ([]secrets.Pattern, error) {
	if len(msgPatterns) == 0 {
		return nil, rpc.NewError(rpc.CodeInvalidArgument, errors.New("at least one pattern is required"))
	}
	patterns := make([]secrets.Pattern, 0, len(msgPatterns))
	for _, msgPattern := range msgPatterns {
		pattern, err := secrets.ParsePattern(msgPattern)
		if err != nil {
			return nil, rpc.NewError(rpc.CodeInvalidArgument, fmt.Errorf("invalid pattern %q: %w", msgPattern, err))
		}
		patterns = append(patterns, pattern)
	}
	return patterns, nil
}
