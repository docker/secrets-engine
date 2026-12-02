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

package logging

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestDefaultLoggerWithOut(t *testing.T) {
	var buf bytes.Buffer
	l := NewDefaultLogger("demo", WithOut(&buf))
	l.Printf("hello")
	l.Warnf("careful")
	l.Errorf("broken")
	out := buf.String()
	for _, want := range []string{"demo: hello", "[WARN] demo: careful", "[ERR] demo: broken"} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
}

func TestLoggerContext(t *testing.T) {
	if _, err := FromContext(context.Background()); err == nil {
		t.Error("FromContext without logger: expected an error")
	}
	l := NewDefaultLogger("ctx")
	got, err := FromContext(WithLogger(context.Background(), l))
	if err != nil || got != l {
		t.Errorf("FromContext = %v, %v; want the stored logger", got, err)
	}
}
