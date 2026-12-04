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
	"cmp"
	"testing"

	"github.com/stretchr/testify/assert"
)

var invalidVersions = []string{
	"",
	"v",
	"1.0.0",
	"v01",
	"v1.02",
	"v1.2.03",
	"v1.2.3.4",
	"v1.",
	"v1..2",
	"v1.2.",
	"v1-pre",
	"v1.2-pre",
	"v1+meta",
	"v1.2+meta",
	"v1.2.3-",
	"v1.2.3+",
	"v1.2.3-alpha.01",
	"v1.2.3-00",
	"v1.2.3-alpha..1",
	"v1.2.3-alpha.",
	"v1.2.3+build+x",
	"v1.2.3-rc_1",
	"v1.2.3+b_1",
	"V1.0.0",
	"v1.0.0 ",
	"v-1",
	"v1.-1.0",

	// Empty identifiers.
	"v1.2.3-.alpha",
	"v1.2.3+.build",
	"v1.2.3+build..1",
	"v1.2.3+build.",

	// Invalid characters.
	"v1.2.3-α",
	"v1.2.3+α",
	"v１.2.3",
	"v1.2.3\n",
	"v1.2.3\t",
	"v1.2.3\x00",
	" v1.2.3",
}

// orderedVersions contains groups of valid versions in ascending
// precedence order. Versions within each group compare equal.
var orderedVersions = [][]string{
	// Abbreviated versions compare equal to their expanded forms.
	{"v0", "v0.0", "v0.0.0"},
	{"v1.0.0-x.7.z.92"},
	{"v1", "v1.0", "v1.0.0"},

	// Numeric pre-release identifiers are compared numerically.
	{"v1.2.3-0"},
	{"v1.2.3-1"},
	{"v1.2.3-2"},
	{"v1.2.3-10"},

	// Numeric identifiers are not limited to uint64.
	{"v1.2.3-18446744073709551615"},
	{"v1.2.3-18446744073709551616"},

	// Non-numeric identifiers sort after numeric identifiers
	// and are compared in ASCII order.
	{"v1.2.3--"},
	{"v1.2.3-01a"},
	{"v1.2.3-0a"},
	{"v1.2.3-A"},
	{"v1.2.3-a"},
	{"v1.2.3-a-b"},

	// Pre-release identifiers are compared individually.
	{"v1.2.3-alpha"},
	{"v1.2.3-alpha.1"},
	{"v1.2.3-alpha.beta"},
	{"v1.2.3-beta"},
	{"v1.2.3-beta.2"},
	{"v1.2.3-beta.11"},

	// Build metadata does not affect precedence.
	{"v1.2.3-rc.1", "v1.2.3-rc.1+build.5", "v1.2.3-rc.1+other"},
	{"v1.2.3", "v1.2.3+build", "v1.2.3+build.01", "v1.2.3+other"},

	// Major, minor, and patch versions are compared numerically.
	{"v1.2.9"},
	{"v1.2.10"},
	{"v1.9.0"},
	{"v1.10.0"},
	{"v2.0.0-0.3.7"},
	{"v2.0.0"},
	{"v10.20.30"},

	// Version numbers are not limited to uint64.
	{"v18446744073709551615.0.0"},
	{"v18446744073709551616.0.0"},
}

func TestParseSemver(t *testing.T) {
	t.Parallel()

	for _, v := range invalidVersions {
		_, ok := parseSemver(v)
		assert.False(t, ok, "parseSemver(%q)", v)
	}

	for _, group := range orderedVersions {
		for _, v := range group {
			_, ok := parseSemver(v)
			assert.True(t, ok, "parseSemver(%q)", v)
		}
	}
}

func TestCompareSemver(t *testing.T) {
	t.Parallel()

	// Invalid versions compare equal to each other and less than
	// any valid version.
	groups := append([][]string{invalidVersions}, orderedVersions...)

	for i, groupA := range groups {
		for j, groupB := range groups {
			want := cmp.Compare(i, j)
			for _, a := range groupA {
				for _, b := range groupB {
					assert.Equal(t, want, compareSemver(a, b),
						"compareSemver(%q, %q)", a, b)
				}
			}
		}
	}
}

func FuzzCompareSemver(f *testing.F) {
	for _, v := range invalidVersions {
		f.Add(v, "v1.2.3-rc.1", "v1.2.3")
	}

	for _, group := range orderedVersions {
		for _, v := range group {
			f.Add(v, "v1.2.3-rc.1", "v1.2.3")
		}
	}

	f.Fuzz(func(t *testing.T, a, b, c string) {
		ab := compareSemver(a, b)
		ba := compareSemver(b, a)
		bc := compareSemver(b, c)
		ac := compareSemver(a, c)

		// Reflexivity.
		assert.Zero(t, compareSemver(a, a))

		// Antisymmetry.
		assert.Equal(t, -ab, ba)

		// Transitivity.
		if ab <= 0 && bc <= 0 {
			assert.LessOrEqual(t, ac, 0)
		}
		if ab >= 0 && bc >= 0 {
			assert.GreaterOrEqual(t, ac, 0)
		}

		// Valid versions sort after invalid versions.
		_, okA := parseSemver(a)
		_, okB := parseSemver(b)
		switch {
		case okA && !okB:
			assert.Equal(t, 1, ab)
		case !okA && okB:
			assert.Equal(t, -1, ab)
		case !okA && !okB:
			assert.Zero(t, ab)
		}
	})
}
