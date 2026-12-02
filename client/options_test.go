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

package client

import (
	"testing"
	"time"
)

func TestTimeoutOptions(t *testing.T) {
	tests := []struct {
		name    string
		value   time.Duration
		wantErr bool
	}{
		{"negative", -time.Second, true},
		{"zero", 0, false},
		{"positive", 5 * time.Second, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := WithTimeout(tc.value)(&config{}); (err != nil) != tc.wantErr {
				t.Errorf("WithTimeout(%v) error = %v, wantErr %v", tc.value, err, tc.wantErr)
			}
			if err := WithResponseTimeout(tc.value)(&config{}); (err != nil) != tc.wantErr {
				t.Errorf("WithResponseTimeout(%v) error = %v, wantErr %v", tc.value, err, tc.wantErr)
			}
		})
	}
}

func TestConnectReasonString(t *testing.T) {
	tests := map[ConnectReason]string{
		ReasonUnknown:          "unknown",
		ReasonNotRunning:       "not running",
		ReasonPermissionDenied: "permission denied",
		ReasonTimeout:          "timeout",
	}
	for reason, want := range tests {
		if got := reason.String(); got != want {
			t.Errorf("ConnectReason(%d).String() = %q, want %q", reason, got, want)
		}
	}
}
