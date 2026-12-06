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

package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_Version(t *testing.T) {
	t.Parallel()
	t.Run("any semver string is a valid version", func(t *testing.T) {
		v, err := NewVersion("v1.0")
		assert.NoError(t, err)
		assert.Equal(t, "v1.0", v.String())
	})
	t.Run("no v prefix", func(t *testing.T) {
		_, err := NewVersion("1.0.0")
		assert.ErrorIs(t, err, ErrVPrefix)
	})
	t.Run("no empty string", func(t *testing.T) {
		_, err := NewVersion("")
		assert.ErrorIs(t, err, ErrEmptyVersion)
	})
	t.Run("invalid semver", func(t *testing.T) {
		v, err := NewVersion("v1.2.3.4")
		assert.EqualError(t, err, "parsing version: invalid version: v1.2.3.4")
		assert.Nil(t, v)
	})
}

func TestMustNewVersion(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "v1.0", MustNewVersion("v1.0").String())
	assert.PanicsWithError(t, "parsing version: empty version", func() {
		MustNewVersion("")
	})
}

func TestCompare(t *testing.T) {
	t.Parallel()

	tests := []struct {
		a, b string
		want int
	}{
		{"v1.0.0", "v2.0.0", -1},
		{"v2.0.0", "v1.0.0", 1},
		{"v1.0.0", "v1.0.0", 0},
		{"v1", "v1.0.0", 0},
		{"v1.0.0-rc.1", "v1.0.0", -1},
		{"v1.0.0+foo", "v1.0.0+bar", 0},
	}

	for _, tc := range tests {
		assert.Equal(t, tc.want,
			Compare(MustNewVersion(tc.a), MustNewVersion(tc.b)),
			"Compare(%q, %q)", tc.a, tc.b)
	}
}

type testVersion string

func (v testVersion) String() string {
	return string(v)
}

func TestCompareInvalid(t *testing.T) {
	t.Parallel()

	validVer := MustNewVersion("v1.0.0")
	invalid := testVersion("invalid")

	assert.Equal(t, -1, Compare(invalid, validVer))
	assert.Equal(t, 1, Compare(validVer, invalid))
	assert.Zero(t, Compare(invalid, testVersion("also-invalid")))
}
