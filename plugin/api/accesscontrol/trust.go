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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	accesscontrolv1 "github.com/docker/secrets-engine/plugin/api/accesscontrol/v1"
	"github.com/docker/secrets-engine/plugin/api/internal/parse"
	"github.com/docker/secrets-engine/plugin/rpc"
	"github.com/docker/secrets-engine/secrets"
)

func (s *accessControlService) authorizesTrustedCertificates() bool {
	ac, ok := s.ac.(TrustedCertificateAccessControl)
	return ok && ac.AuthorizesTrustedCertificates()
}

func errUnsupportedOperation() error {
	return invalidArgument("missing or unsupported operation")
}

func invalidArgument(format string, args ...any) error {
	return rpc.NewError(rpc.CodeInvalidArgument, fmt.Errorf(format, args...))
}

func addTrustedCertificateFromProto(p *accesscontrolv1.AddTrustedCertificateOperation) (*AddTrustedCertificate, error) {
	switch p.WhichCertificate() {
	case accesscontrolv1.AddTrustedCertificateOperation_Darwin_case:
		d := p.GetDarwin()
		cert, err := darwinSigningCertificateFromProto(d.GetCertificate())
		if err != nil {
			return nil, err
		}
		op := &AddDarwinCertificate{Certificate: cert}
		for _, a := range d.GetApplications() {
			if a.GetIdentifier() == "" {
				return nil, invalidArgument("application identifier is required")
			}
			patterns, err := parse.Patterns(a.GetPatterns())
			if err != nil {
				return nil, err
			}
			op.Applications = append(op.Applications, DarwinApplication{
				Identifier: a.GetIdentifier(),
				Patterns:   patterns,
			})
		}
		return &AddTrustedCertificate{Darwin: op}, nil
	case accesscontrolv1.AddTrustedCertificateOperation_DarwinAdHocBinary_case:
		b := p.GetDarwinAdHocBinary()
		if err := validateAdHocBinary(b.GetCdHash(), b.GetIdentifier()); err != nil {
			return nil, err
		}
		patterns, err := parse.Patterns(b.GetPatterns())
		if err != nil {
			return nil, err
		}
		return &AddTrustedCertificate{DarwinAdHocBinary: &AddDarwinAdHocBinary{
			CDHash:     b.GetCdHash(),
			Identifier: b.GetIdentifier(),
			Patterns:   patterns,
		}}, nil
	default:
		return nil, invalidArgument("add_trusted_certificate: missing or unsupported certificate")
	}
}

func deleteTrustedCertificateFromProto(p *accesscontrolv1.DeleteTrustedCertificateOperation) (*DeleteTrustedCertificate, error) {
	switch p.WhichCertificate() {
	case accesscontrolv1.DeleteTrustedCertificateOperation_Darwin_case:
		d := p.GetDarwin()
		cert, err := darwinSigningCertificateFromProto(d.GetCertificate())
		if err != nil {
			return nil, err
		}
		for _, identifier := range d.GetApplications() {
			if identifier == "" {
				return nil, invalidArgument("application identifier is required")
			}
		}
		return &DeleteTrustedCertificate{Darwin: &DeleteDarwinCertificate{
			Certificate:  cert,
			Applications: d.GetApplications(),
		}}, nil
	case accesscontrolv1.DeleteTrustedCertificateOperation_DarwinAdHocBinary_case:
		b := p.GetDarwinAdHocBinary()
		if err := validateAdHocBinary(b.GetCdHash(), b.GetIdentifier()); err != nil {
			return nil, err
		}
		return &DeleteTrustedCertificate{DarwinAdHocBinary: &DeleteDarwinAdHocBinary{
			CDHash:     b.GetCdHash(),
			Identifier: b.GetIdentifier(),
		}}, nil
	default:
		return nil, invalidArgument("delete_trusted_certificate: missing or unsupported certificate")
	}
}

func darwinSigningCertificateFromProto(p *accesscontrolv1.DarwinSigningCertificate) (DarwinSigningCertificate, error) {
	if p == nil {
		return DarwinSigningCertificate{}, invalidArgument("certificate is required")
	}
	fingerprint := p.GetFingerprintSha256()
	if raw, err := hex.DecodeString(fingerprint); err != nil || len(raw) != sha256.Size {
		return DarwinSigningCertificate{}, invalidArgument("fingerprint_sha256 must be a hex-encoded SHA-256 hash, got %q", fingerprint)
	}
	cert := DarwinSigningCertificate{
		FingerprintSHA256:  fingerprint,
		CommonName:         p.GetCommonName(),
		Organization:       p.GetOrganization(),
		OrganizationalUnit: p.GetOrganizationalUnit(),
	}
	if t := p.GetExpiresAt(); t != nil {
		if err := t.CheckValid(); err != nil {
			return DarwinSigningCertificate{}, invalidArgument("invalid expires_at: %w", err)
		}
		cert.ExpiresAt = t.AsTime()
	}
	return cert, nil
}

func validateAdHocBinary(cdHash, identifier string) error {
	if raw, err := hex.DecodeString(cdHash); err != nil || len(raw) == 0 {
		return invalidArgument("cd_hash must be a hex-encoded hash, got %q", cdHash)
	}
	if identifier == "" {
		return invalidArgument("identifier is required")
	}
	return nil
}

// NewAuthorizeRequest encodes req into its wire form. It fails unless req
// holds exactly one operation.
func NewAuthorizeRequest(req AuthorizeRequest) (*accesscontrolv1.AuthorizeRequest, error) {
	operations := 0
	if len(req.Patterns) > 0 {
		operations++
	}
	if req.AddTrustedCertificate != nil {
		operations++
	}
	if req.DeleteTrustedCertificate != nil {
		operations++
	}
	switch {
	case operations == 0:
		return nil, errors.New("authorize request has no operation")
	case operations > 1:
		return nil, errors.New("authorize request has more than one operation")
	}

	b := accesscontrolv1.AuthorizeRequest_builder{
		Requester: NewRequester(req.ProcessInfo, req.SigningInfo),
	}
	switch {
	case req.AddTrustedCertificate != nil:
		op, err := addTrustedCertificateToProto(req.AddTrustedCertificate)
		if err != nil {
			return nil, err
		}
		b.AddTrustedCertificate = op
	case req.DeleteTrustedCertificate != nil:
		op, err := deleteTrustedCertificateToProto(req.DeleteTrustedCertificate)
		if err != nil {
			return nil, err
		}
		b.DeleteTrustedCertificate = op
	default:
		b.GetSecrets = accesscontrolv1.GetSecretsOperation_builder{
			Patterns: patternsToProto(req.Patterns),
		}.Build()
	}
	return b.Build(), nil
}

func addTrustedCertificateToProto(op *AddTrustedCertificate) (*accesscontrolv1.AddTrustedCertificateOperation, error) {
	switch {
	case op.Darwin != nil && op.DarwinAdHocBinary != nil:
		return nil, errors.New("add trusted certificate has more than one certificate")
	case op.Darwin != nil:
		db := accesscontrolv1.AddTrustedCertificateOperation_DarwinCertificate_builder{
			Certificate: darwinSigningCertificateToProto(op.Darwin.Certificate),
		}
		for _, a := range op.Darwin.Applications {
			db.Applications = append(db.Applications, accesscontrolv1.AddTrustedCertificateOperation_DarwinApplication_builder{
				Identifier: proto.String(a.Identifier),
				Patterns:   patternsToProto(a.Patterns),
			}.Build())
		}
		return accesscontrolv1.AddTrustedCertificateOperation_builder{Darwin: db.Build()}.Build(), nil
	case op.DarwinAdHocBinary != nil:
		return accesscontrolv1.AddTrustedCertificateOperation_builder{
			DarwinAdHocBinary: accesscontrolv1.AddTrustedCertificateOperation_DarwinAdHocBinary_builder{
				CdHash:     proto.String(op.DarwinAdHocBinary.CDHash),
				Identifier: proto.String(op.DarwinAdHocBinary.Identifier),
				Patterns:   patternsToProto(op.DarwinAdHocBinary.Patterns),
			}.Build(),
		}.Build(), nil
	default:
		return nil, errors.New("add trusted certificate has no certificate")
	}
}

func deleteTrustedCertificateToProto(op *DeleteTrustedCertificate) (*accesscontrolv1.DeleteTrustedCertificateOperation, error) {
	switch {
	case op.Darwin != nil && op.DarwinAdHocBinary != nil:
		return nil, errors.New("delete trusted certificate has more than one certificate")
	case op.Darwin != nil:
		return accesscontrolv1.DeleteTrustedCertificateOperation_builder{
			Darwin: accesscontrolv1.DeleteTrustedCertificateOperation_DarwinCertificate_builder{
				Certificate:  darwinSigningCertificateToProto(op.Darwin.Certificate),
				Applications: op.Darwin.Applications,
			}.Build(),
		}.Build(), nil
	case op.DarwinAdHocBinary != nil:
		return accesscontrolv1.DeleteTrustedCertificateOperation_builder{
			DarwinAdHocBinary: accesscontrolv1.DeleteTrustedCertificateOperation_DarwinAdHocBinary_builder{
				CdHash:     proto.String(op.DarwinAdHocBinary.CDHash),
				Identifier: proto.String(op.DarwinAdHocBinary.Identifier),
			}.Build(),
		}.Build(), nil
	default:
		return nil, errors.New("delete trusted certificate has no certificate")
	}
}

func darwinSigningCertificateToProto(cert DarwinSigningCertificate) *accesscontrolv1.DarwinSigningCertificate {
	b := accesscontrolv1.DarwinSigningCertificate_builder{
		FingerprintSha256:  proto.String(cert.FingerprintSHA256),
		CommonName:         proto.String(cert.CommonName),
		Organization:       proto.String(cert.Organization),
		OrganizationalUnit: proto.String(cert.OrganizationalUnit),
	}
	if !cert.ExpiresAt.IsZero() {
		b.ExpiresAt = timestamppb.New(cert.ExpiresAt)
	}
	return b.Build()
}

func patternsToProto(patterns []secrets.Pattern) []string {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, p.String())
	}
	return out
}
