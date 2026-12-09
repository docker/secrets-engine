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

package accesscontrol

import (
	"context"
	"time"

	"github.com/docker/secrets-engine/client/api/resolver"
	"github.com/docker/secrets-engine/secrets"
)

type AccessControl interface {
	Authorize(ctx context.Context, req AuthorizeRequest) (resolver.AuthorizeResponse, error)
}

// TrustedCertificateAccessControl is an AccessControl that also decides the
// trust operations. The handler rejects them for any other module.
type TrustedCertificateAccessControl interface {
	AccessControl
	AuthorizesTrustedCertificates() bool
}

// AuthorizeRequest holds exactly one operation: AddTrustedCertificate,
// DeleteTrustedCertificate, or, when both are nil, Patterns.
type AuthorizeRequest struct {
	Patterns []secrets.Pattern
	ProcessInfo
	SigningInfo

	AddTrustedCertificate    *AddTrustedCertificate
	DeleteTrustedCertificate *DeleteTrustedCertificate
}

// AddTrustedCertificate holds exactly one case.
type AddTrustedCertificate struct {
	Darwin            *AddDarwinCertificate
	DarwinAdHocBinary *AddDarwinAdHocBinary
}

type AddDarwinCertificate struct {
	Certificate  DarwinSigningCertificate
	Applications []DarwinApplication
}

type DarwinApplication struct {
	Identifier string
	Patterns   []secrets.Pattern
}

type AddDarwinAdHocBinary struct {
	CDHash     string
	Identifier string
	Patterns   []secrets.Pattern
}

// DeleteTrustedCertificate holds exactly one case.
type DeleteTrustedCertificate struct {
	Darwin            *DeleteDarwinCertificate
	DarwinAdHocBinary *DeleteDarwinAdHocBinary
}

type DeleteDarwinCertificate struct {
	Certificate  DarwinSigningCertificate
	Applications []string
}

type DeleteDarwinAdHocBinary struct {
	CDHash     string
	Identifier string
}

type DarwinSigningCertificate struct {
	FingerprintSHA256  string
	CommonName         string
	Organization       string
	OrganizationalUnit string
	ExpiresAt          time.Time
}

type ProcessInfo struct {
	PID                int
	Name               string
	AbsoluteBinaryPath string
}

type SigningInfoBase struct {
	SignedByDocker bool
}
