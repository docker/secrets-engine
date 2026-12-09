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
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/docker/secrets-engine/client/api/resolver"
	accesscontrolv1 "github.com/docker/secrets-engine/plugin/api/accesscontrol/v1"
	"github.com/docker/secrets-engine/plugin/rpc"
	"github.com/docker/secrets-engine/secrets"
)

type stubAccessControl struct {
	called  bool
	allowed bool
	err     error

	authReq AuthorizeRequest
	expiry  time.Time
}

func (s *stubAccessControl) Authorize(_ context.Context, req AuthorizeRequest) (resolver.AuthorizeResponse, error) {
	s.called = true
	s.authReq = req
	return resolver.AuthorizeResponse{Expiry: s.expiry, Allow: s.allowed}, s.err
}

func getSecrets(patterns ...string) *accesscontrolv1.GetSecretsOperation {
	return accesscontrolv1.GetSecretsOperation_builder{Patterns: patterns}.Build()
}

func TestAuthorize(t *testing.T) {
	t.Parallel()

	t.Run("requires an operation", func(t *testing.T) {
		ac := &stubAccessControl{}
		svc := NewAccessControlHandler(ac)

		req := accesscontrolv1.AuthorizeRequest_builder{
			Requester: accesscontrolv1.Requester_builder{Pid: proto.Int32(42)}.Build(),
		}.Build()

		_, err := svc.Authorize(t.Context(), req)
		require.Error(t, err)
		assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
		assert.ErrorContains(t, err, "missing or unsupported operation")
		assert.False(t, ac.called, "access control must not run without an operation")
	})

	t.Run("requires at least one pattern", func(t *testing.T) {
		ac := &stubAccessControl{}
		svc := NewAccessControlHandler(ac)

		req := accesscontrolv1.AuthorizeRequest_builder{
			GetSecrets: getSecrets(),
			Requester:  accesscontrolv1.Requester_builder{Pid: proto.Int32(42)}.Build(),
		}.Build()
		require.True(t, req.HasGetSecrets())

		_, err := svc.Authorize(t.Context(), req)
		require.Error(t, err)
		assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
		assert.ErrorContains(t, err, "at least one pattern is required")
		assert.False(t, ac.called, "access control must not run without a pattern")
	})

	t.Run("rejects an invalid pattern", func(t *testing.T) {
		ac := &stubAccessControl{allowed: true}
		svc := NewAccessControlHandler(ac)

		req := accesscontrolv1.AuthorizeRequest_builder{
			GetSecrets: getSecrets("docker/auth/hub/joe", ""),
			Requester:  accesscontrolv1.Requester_builder{Pid: proto.Int32(42)}.Build(),
		}.Build()

		_, err := svc.Authorize(t.Context(), req)
		require.Error(t, err)
		assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
		assert.ErrorContains(t, err, "invalid pattern")
		assert.False(t, ac.called, "access control must not run with an invalid pattern")
	})

	t.Run("forwards all patterns", func(t *testing.T) {
		expiry := time.Now().Add(time.Hour).UTC()
		ac := &stubAccessControl{expiry: expiry, allowed: true}
		svc := NewAccessControlHandler(ac)

		req := accesscontrolv1.AuthorizeRequest_builder{
			GetSecrets: getSecrets("docker/auth/hub/joe", "acme/api-token"),
			Requester:  accesscontrolv1.Requester_builder{Pid: proto.Int32(42)}.Build(),
		}.Build()

		resp, err := svc.Authorize(t.Context(), req)
		require.NoError(t, err)
		assert.True(t, resp.GetExpiresAt().AsTime().Equal(expiry), "expiry must round-trip")
		assert.Equal(t, accesscontrolv1.Decision_DECISION_ALLOW, resp.GetDecision())

		require.True(t, ac.called)
		require.Len(t, ac.authReq.Patterns, 2)
		assert.Equal(t, "docker/auth/hub/joe", ac.authReq.Patterns[0].String())
		assert.Equal(t, "acme/api-token", ac.authReq.Patterns[1].String())
	})

	t.Run("returns a deny decision without an error", func(t *testing.T) {
		ac := &stubAccessControl{}
		svc := NewAccessControlHandler(ac)

		req := accesscontrolv1.AuthorizeRequest_builder{
			GetSecrets: getSecrets("docker/auth/hub/joe"),
			Requester:  accesscontrolv1.Requester_builder{Pid: proto.Int32(42)}.Build(),
		}.Build()

		resp, err := svc.Authorize(t.Context(), req)
		require.NoError(t, err)
		assert.Equal(t, accesscontrolv1.Decision_DECISION_DENY, resp.GetDecision())
	})

	t.Run("maps denial to permission denied", func(t *testing.T) {
		ac := &stubAccessControl{err: secrets.ErrAccessDenied}
		svc := NewAccessControlHandler(ac)

		req := accesscontrolv1.AuthorizeRequest_builder{
			GetSecrets: getSecrets("docker/auth/hub/joe"),
			Requester:  accesscontrolv1.Requester_builder{Pid: proto.Int32(42)}.Build(),
		}.Build()

		_, err := svc.Authorize(t.Context(), req)
		require.Error(t, err)
		assert.Equal(t, rpc.CodePermissionDenied, rpc.CodeOf(err))
	})

	t.Run("maps other errors to internal and names the patterns", func(t *testing.T) {
		ac := &stubAccessControl{err: errors.New("boom")}
		svc := NewAccessControlHandler(ac)

		req := accesscontrolv1.AuthorizeRequest_builder{
			GetSecrets: getSecrets("docker/auth/hub/joe", "acme/api-token"),
			Requester:  accesscontrolv1.Requester_builder{Pid: proto.Int32(42)}.Build(),
		}.Build()

		_, err := svc.Authorize(t.Context(), req)
		require.Error(t, err)
		assert.Equal(t, rpc.CodeInternal, rpc.CodeOf(err))
		assert.ErrorContains(t, err, `authorize failed for ["docker/auth/hub/joe" "acme/api-token"]: boom`)
	})

	t.Run("passes get_secrets to a module that authorizes trusted certificates", func(t *testing.T) {
		ac := &stubTrustAccessControl{stubAccessControl: stubAccessControl{allowed: true}, supported: true}
		svc := NewAccessControlHandler(ac)

		req := accesscontrolv1.AuthorizeRequest_builder{
			GetSecrets: getSecrets("docker/auth/hub/joe"),
			Requester:  accesscontrolv1.Requester_builder{Pid: proto.Int32(42)}.Build(),
		}.Build()

		resp, err := svc.Authorize(t.Context(), req)
		require.NoError(t, err)
		assert.Equal(t, accesscontrolv1.Decision_DECISION_ALLOW, resp.GetDecision())
		require.Len(t, ac.authReq.Patterns, 1)
		assert.Nil(t, ac.authReq.AddTrustedCertificate)
		assert.Nil(t, ac.authReq.DeleteTrustedCertificate)
	})
}

type stubTrustAccessControl struct {
	stubAccessControl
	supported bool
}

func (s *stubTrustAccessControl) AuthorizesTrustedCertificates() bool {
	return s.supported
}

const (
	testFingerprint = "3f6b76c0d529ea070e5b39d6d41eb589f4e7d2e7ed4323de911e819a0a1b2c3d"
	testCDHash      = "d529ea070e5b39d6d41eb589f4e7d2e7ed4323de"
)

var testExpiry = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

func testRequester() *accesscontrolv1.Requester {
	return accesscontrolv1.Requester_builder{
		Pid:                proto.Int32(42),
		Name:               proto.String("docker"),
		AbsoluteBinaryPath: proto.String("/usr/local/bin/docker"),
	}.Build()
}

func darwinCertificate(fingerprint string) *accesscontrolv1.DarwinSigningCertificate {
	return accesscontrolv1.DarwinSigningCertificate_builder{
		FingerprintSha256:  proto.String(fingerprint),
		CommonName:         proto.String("Developer ID Application: Acme Inc (ABCDE12345)"),
		Organization:       proto.String("Acme Inc"),
		OrganizationalUnit: proto.String("ABCDE12345"),
		ExpiresAt:          timestamppb.New(testExpiry),
	}.Build()
}

func darwinApplication(identifier string, patterns ...string) *accesscontrolv1.AddTrustedCertificateOperation_DarwinApplication {
	return accesscontrolv1.AddTrustedCertificateOperation_DarwinApplication_builder{
		Identifier: proto.String(identifier),
		Patterns:   patterns,
	}.Build()
}

func addDarwin(cert *accesscontrolv1.DarwinSigningCertificate, apps ...*accesscontrolv1.AddTrustedCertificateOperation_DarwinApplication) *accesscontrolv1.AuthorizeRequest {
	return accesscontrolv1.AuthorizeRequest_builder{
		Requester: testRequester(),
		AddTrustedCertificate: accesscontrolv1.AddTrustedCertificateOperation_builder{
			Darwin: accesscontrolv1.AddTrustedCertificateOperation_DarwinCertificate_builder{
				Certificate:  cert,
				Applications: apps,
			}.Build(),
		}.Build(),
	}.Build()
}

func addAdHoc(cdHash, identifier string, patterns ...string) *accesscontrolv1.AuthorizeRequest {
	return accesscontrolv1.AuthorizeRequest_builder{
		Requester: testRequester(),
		AddTrustedCertificate: accesscontrolv1.AddTrustedCertificateOperation_builder{
			DarwinAdHocBinary: accesscontrolv1.AddTrustedCertificateOperation_DarwinAdHocBinary_builder{
				CdHash:     proto.String(cdHash),
				Identifier: proto.String(identifier),
				Patterns:   patterns,
			}.Build(),
		}.Build(),
	}.Build()
}

func deleteDarwin(cert *accesscontrolv1.DarwinSigningCertificate, apps ...string) *accesscontrolv1.AuthorizeRequest {
	return accesscontrolv1.AuthorizeRequest_builder{
		Requester: testRequester(),
		DeleteTrustedCertificate: accesscontrolv1.DeleteTrustedCertificateOperation_builder{
			Darwin: accesscontrolv1.DeleteTrustedCertificateOperation_DarwinCertificate_builder{
				Certificate:  cert,
				Applications: apps,
			}.Build(),
		}.Build(),
	}.Build()
}

func deleteAdHoc(cdHash, identifier string) *accesscontrolv1.AuthorizeRequest {
	return accesscontrolv1.AuthorizeRequest_builder{
		Requester: testRequester(),
		DeleteTrustedCertificate: accesscontrolv1.DeleteTrustedCertificateOperation_builder{
			DarwinAdHocBinary: accesscontrolv1.DeleteTrustedCertificateOperation_DarwinAdHocBinary_builder{
				CdHash:     proto.String(cdHash),
				Identifier: proto.String(identifier),
			}.Build(),
		}.Build(),
	}.Build()
}

func testProcessInfo() ProcessInfo {
	return ProcessInfo{PID: 42, Name: "docker", AbsoluteBinaryPath: "/usr/local/bin/docker"}
}

func testCertificate() DarwinSigningCertificate {
	return DarwinSigningCertificate{
		FingerprintSHA256:  testFingerprint,
		CommonName:         "Developer ID Application: Acme Inc (ABCDE12345)",
		Organization:       "Acme Inc",
		OrganizationalUnit: "ABCDE12345",
		ExpiresAt:          testExpiry,
	}
}

func trustRequests() map[string]AuthorizeRequest {
	return map[string]AuthorizeRequest{
		"add darwin": {
			ProcessInfo: testProcessInfo(),
			AddTrustedCertificate: &AddTrustedCertificate{Darwin: &AddDarwinCertificate{
				Certificate: testCertificate(),
				Applications: []DarwinApplication{
					{Identifier: "com.acme.app", Patterns: []secrets.Pattern{secrets.MustParsePattern("acme/**")}},
					{Identifier: "*", Patterns: []secrets.Pattern{
						secrets.MustParsePattern("docker/auth/hub/joe"),
						secrets.MustParsePattern("acme/api-token"),
					}},
				},
			}},
		},
		"add darwin without applications": {
			ProcessInfo: testProcessInfo(),
			AddTrustedCertificate: &AddTrustedCertificate{Darwin: &AddDarwinCertificate{
				Certificate: DarwinSigningCertificate{FingerprintSHA256: testFingerprint},
			}},
		},
		"add darwin ad hoc binary": {
			ProcessInfo: testProcessInfo(),
			AddTrustedCertificate: &AddTrustedCertificate{DarwinAdHocBinary: &AddDarwinAdHocBinary{
				CDHash:     testCDHash,
				Identifier: "acme-cli",
				Patterns:   []secrets.Pattern{secrets.MustParsePattern("acme/api-token")},
			}},
		},
		"delete darwin applications": {
			ProcessInfo: testProcessInfo(),
			DeleteTrustedCertificate: &DeleteTrustedCertificate{Darwin: &DeleteDarwinCertificate{
				Certificate:  testCertificate(),
				Applications: []string{"com.acme.app", "*"},
			}},
		},
		"delete darwin certificate": {
			ProcessInfo: testProcessInfo(),
			DeleteTrustedCertificate: &DeleteTrustedCertificate{Darwin: &DeleteDarwinCertificate{
				Certificate: testCertificate(),
			}},
		},
		"delete darwin ad hoc binary": {
			ProcessInfo: testProcessInfo(),
			DeleteTrustedCertificate: &DeleteTrustedCertificate{DarwinAdHocBinary: &DeleteDarwinAdHocBinary{
				CDHash:     testCDHash,
				Identifier: "acme-cli",
			}},
		},
	}
}

func TestAuthorizeTrustedCertificate(t *testing.T) {
	t.Parallel()

	want := trustRequests()
	decodes := map[string]*accesscontrolv1.AuthorizeRequest{
		"add darwin": addDarwin(darwinCertificate(testFingerprint),
			darwinApplication("com.acme.app", "acme/**"),
			darwinApplication("*", "docker/auth/hub/joe", "acme/api-token"),
		),
		"add darwin without applications": addDarwin(
			accesscontrolv1.DarwinSigningCertificate_builder{FingerprintSha256: proto.String(testFingerprint)}.Build(),
		),
		"add darwin ad hoc binary":    addAdHoc(testCDHash, "acme-cli", "acme/api-token"),
		"delete darwin applications":  deleteDarwin(darwinCertificate(testFingerprint), "com.acme.app", "*"),
		"delete darwin certificate":   deleteDarwin(darwinCertificate(testFingerprint)),
		"delete darwin ad hoc binary": deleteAdHoc(testCDHash, "acme-cli"),
	}
	require.Len(t, decodes, len(want))
	for name, msg := range decodes {
		t.Run("decodes "+name, func(t *testing.T) {
			expiry := time.Now().Add(time.Hour).UTC()
			ac := &stubTrustAccessControl{stubAccessControl: stubAccessControl{allowed: true, expiry: expiry}, supported: true}
			svc := NewAccessControlHandler(ac)

			resp, err := svc.Authorize(t.Context(), msg)
			require.NoError(t, err)
			assert.Equal(t, accesscontrolv1.Decision_DECISION_ALLOW, resp.GetDecision())
			assert.True(t, resp.GetExpiresAt().AsTime().Equal(expiry), "expiry must round-trip")

			require.True(t, ac.called)
			assert.Empty(t, ac.authReq.Patterns)
			assert.Equal(t, want[name], ac.authReq)
		})
	}

	invalid := []struct {
		name string
		msg  *accesscontrolv1.AuthorizeRequest
		want string
	}{
		{
			name: "an add without a certificate case",
			msg: accesscontrolv1.AuthorizeRequest_builder{
				Requester:             testRequester(),
				AddTrustedCertificate: &accesscontrolv1.AddTrustedCertificateOperation{},
			}.Build(),
			want: "add_trusted_certificate: missing or unsupported certificate",
		},
		{
			name: "an add without a certificate",
			msg:  addDarwin(nil, darwinApplication("com.acme.app", "acme/**")),
			want: "certificate is required",
		},
		{
			name: "an add without a fingerprint",
			msg:  addDarwin(darwinCertificate("")),
			want: "fingerprint_sha256 must be a hex-encoded SHA-256 hash",
		},
		{
			name: "an add with a fingerprint that is not hex",
			msg:  addDarwin(darwinCertificate(strings.Repeat("z", 64))),
			want: "fingerprint_sha256 must be a hex-encoded SHA-256 hash",
		},
		{
			name: "an add with a fingerprint of the wrong length",
			msg:  addDarwin(darwinCertificate(testCDHash)),
			want: "fingerprint_sha256 must be a hex-encoded SHA-256 hash",
		},
		{
			name: "an add with an invalid expiry",
			msg: addDarwin(accesscontrolv1.DarwinSigningCertificate_builder{
				FingerprintSha256: proto.String(testFingerprint),
				ExpiresAt:         &timestamppb.Timestamp{Nanos: -1},
			}.Build()),
			want: "invalid expires_at",
		},
		{
			name: "an application without an identifier",
			msg:  addDarwin(darwinCertificate(testFingerprint), darwinApplication("", "acme/**")),
			want: "application identifier is required",
		},
		{
			name: "an application without patterns",
			msg:  addDarwin(darwinCertificate(testFingerprint), darwinApplication("com.acme.app")),
			want: "at least one pattern is required",
		},
		{
			name: "an application with an invalid pattern",
			msg:  addDarwin(darwinCertificate(testFingerprint), darwinApplication("com.acme.app", "acme/**", "")),
			want: "invalid pattern",
		},
		{
			name: "an ad hoc add without a cd hash",
			msg:  addAdHoc("", "acme-cli", "acme/api-token"),
			want: "cd_hash must be a hex-encoded hash",
		},
		{
			name: "an ad hoc add with a cd hash that is not hex",
			msg:  addAdHoc("not-hex", "acme-cli", "acme/api-token"),
			want: "cd_hash must be a hex-encoded hash",
		},
		{
			name: "an ad hoc add without an identifier",
			msg:  addAdHoc(testCDHash, "", "acme/api-token"),
			want: "identifier is required",
		},
		{
			name: "an ad hoc add without patterns",
			msg:  addAdHoc(testCDHash, "acme-cli"),
			want: "at least one pattern is required",
		},
		{
			name: "an ad hoc add with an invalid pattern",
			msg:  addAdHoc(testCDHash, "acme-cli", ""),
			want: "invalid pattern",
		},
		{
			name: "a delete without a certificate case",
			msg: accesscontrolv1.AuthorizeRequest_builder{
				Requester:                testRequester(),
				DeleteTrustedCertificate: &accesscontrolv1.DeleteTrustedCertificateOperation{},
			}.Build(),
			want: "delete_trusted_certificate: missing or unsupported certificate",
		},
		{
			name: "a delete without a certificate",
			msg:  deleteDarwin(nil),
			want: "certificate is required",
		},
		{
			name: "a delete without a fingerprint",
			msg:  deleteDarwin(darwinCertificate("")),
			want: "fingerprint_sha256 must be a hex-encoded SHA-256 hash",
		},
		{
			name: "a delete with a fingerprint that is not hex",
			msg:  deleteDarwin(darwinCertificate(strings.Repeat("z", 64))),
			want: "fingerprint_sha256 must be a hex-encoded SHA-256 hash",
		},
		{
			name: "a delete with an invalid expiry",
			msg: deleteDarwin(accesscontrolv1.DarwinSigningCertificate_builder{
				FingerprintSha256: proto.String(testFingerprint),
				ExpiresAt:         &timestamppb.Timestamp{Nanos: -1},
			}.Build()),
			want: "invalid expires_at",
		},
		{
			name: "a delete with an empty application identifier",
			msg:  deleteDarwin(darwinCertificate(testFingerprint), "com.acme.app", ""),
			want: "application identifier is required",
		},
		{
			name: "an ad hoc delete without a cd hash",
			msg:  deleteAdHoc("", "acme-cli"),
			want: "cd_hash must be a hex-encoded hash",
		},
		{
			name: "an ad hoc delete with a cd hash that is not hex",
			msg:  deleteAdHoc("not-hex", "acme-cli"),
			want: "cd_hash must be a hex-encoded hash",
		},
		{
			name: "an ad hoc delete without an identifier",
			msg:  deleteAdHoc(testCDHash, ""),
			want: "identifier is required",
		},
		{
			name: "an add without a requester",
			msg: accesscontrolv1.AuthorizeRequest_builder{
				AddTrustedCertificate: addAdHoc(testCDHash, "acme-cli", "acme/api-token").GetAddTrustedCertificate(),
			}.Build(),
			want: "requester is required",
		},
		{
			name: "a delete without a requester",
			msg: accesscontrolv1.AuthorizeRequest_builder{
				DeleteTrustedCertificate: deleteAdHoc(testCDHash, "acme-cli").GetDeleteTrustedCertificate(),
			}.Build(),
			want: "requester is required",
		},
		{
			name: "a request without an operation",
			msg:  accesscontrolv1.AuthorizeRequest_builder{Requester: testRequester()}.Build(),
			want: "missing or unsupported operation",
		},
	}
	for _, tc := range invalid {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			ac := &stubTrustAccessControl{stubAccessControl: stubAccessControl{allowed: true}, supported: true}
			svc := NewAccessControlHandler(ac)

			_, err := svc.Authorize(t.Context(), tc.msg)
			require.Error(t, err)
			assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
			assert.ErrorContains(t, err, tc.want)
			assert.False(t, ac.called, "access control must not run with an invalid request")
		})
	}

	unsupported := map[string]AccessControl{
		"a module that only authorizes secrets":    &stubAccessControl{allowed: true},
		"a module that reports it does not decide": &stubTrustAccessControl{stubAccessControl: stubAccessControl{allowed: true}},
	}
	for name, ac := range unsupported {
		for op, msg := range map[string]*accesscontrolv1.AuthorizeRequest{
			"an add":    addAdHoc(testCDHash, "acme-cli", "acme/api-token"),
			"a delete":  deleteAdHoc(testCDHash, "acme-cli"),
			"a bad add": addAdHoc("", "", ""),
		} {
			t.Run("keeps "+op+" from "+name, func(t *testing.T) {
				svc := NewAccessControlHandler(ac)

				_, err := svc.Authorize(t.Context(), msg)
				require.Error(t, err)
				assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
				assert.ErrorContains(t, err, "missing or unsupported operation")
			})
		}
		t.Run("never calls "+name, func(t *testing.T) {
			switch s := ac.(type) {
			case *stubAccessControl:
				assert.False(t, s.called)
			case *stubTrustAccessControl:
				assert.False(t, s.called)
			}
		})
	}

	t.Run("maps denial to permission denied", func(t *testing.T) {
		ac := &stubTrustAccessControl{stubAccessControl: stubAccessControl{err: secrets.ErrAccessDenied}, supported: true}
		svc := NewAccessControlHandler(ac)

		_, err := svc.Authorize(t.Context(), deleteAdHoc(testCDHash, "acme-cli"))
		require.Error(t, err)
		assert.Equal(t, rpc.CodePermissionDenied, rpc.CodeOf(err))
	})

	t.Run("maps other errors to internal and names the operation", func(t *testing.T) {
		ac := &stubTrustAccessControl{stubAccessControl: stubAccessControl{err: errors.New("boom")}, supported: true}
		svc := NewAccessControlHandler(ac)

		_, err := svc.Authorize(t.Context(), addAdHoc(testCDHash, "acme-cli", "acme/api-token"))
		require.Error(t, err)
		assert.Equal(t, rpc.CodeInternal, rpc.CodeOf(err))
		assert.ErrorContains(t, err, "authorize failed for add_trusted_certificate: boom")
	})

	t.Run("returns a deny decision without an error", func(t *testing.T) {
		ac := &stubTrustAccessControl{supported: true}
		svc := NewAccessControlHandler(ac)

		resp, err := svc.Authorize(t.Context(), addAdHoc(testCDHash, "acme-cli", "acme/api-token"))
		require.NoError(t, err)
		assert.Equal(t, accesscontrolv1.Decision_DECISION_DENY, resp.GetDecision())
	})
}

func TestNewAuthorizeRequest(t *testing.T) {
	t.Parallel()

	requests := trustRequests()
	requests["get secrets"] = AuthorizeRequest{
		ProcessInfo: testProcessInfo(),
		Patterns: []secrets.Pattern{
			secrets.MustParsePattern("docker/auth/hub/joe"),
			secrets.MustParsePattern("acme/**"),
		},
	}
	for name, req := range requests {
		t.Run("round-trips "+name, func(t *testing.T) {
			msg, err := NewAuthorizeRequest(req)
			require.NoError(t, err)
			assert.Equal(t, req.AddTrustedCertificate != nil, msg.HasAddTrustedCertificate())
			assert.Equal(t, req.DeleteTrustedCertificate != nil, msg.HasDeleteTrustedCertificate())
			assert.Equal(t, len(req.Patterns) > 0, msg.HasGetSecrets())

			ac := &stubTrustAccessControl{stubAccessControl: stubAccessControl{allowed: true}, supported: true}
			_, err = NewAccessControlHandler(ac).Authorize(t.Context(), msg)
			require.NoError(t, err)
			require.True(t, ac.called)
			assert.Equal(t, req, ac.authReq)
		})
	}

	add := requests["add darwin ad hoc binary"].AddTrustedCertificate
	del := requests["delete darwin ad hoc binary"].DeleteTrustedCertificate
	patterns := requests["get secrets"].Patterns
	invalid := []struct {
		name string
		req  AuthorizeRequest
		want string
	}{
		{name: "a request without an operation", req: AuthorizeRequest{ProcessInfo: testProcessInfo()}, want: "no operation"},
		{name: "patterns with an add", req: AuthorizeRequest{Patterns: patterns, AddTrustedCertificate: add}, want: "more than one operation"},
		{name: "patterns with a delete", req: AuthorizeRequest{Patterns: patterns, DeleteTrustedCertificate: del}, want: "more than one operation"},
		{name: "an add with a delete", req: AuthorizeRequest{AddTrustedCertificate: add, DeleteTrustedCertificate: del}, want: "more than one operation"},
		{name: "an add without a certificate", req: AuthorizeRequest{AddTrustedCertificate: &AddTrustedCertificate{}}, want: "no certificate"},
		{
			name: "an add with two certificates",
			req: AuthorizeRequest{AddTrustedCertificate: &AddTrustedCertificate{
				Darwin:            &AddDarwinCertificate{Certificate: testCertificate()},
				DarwinAdHocBinary: add.DarwinAdHocBinary,
			}},
			want: "more than one certificate",
		},
		{name: "a delete without a certificate", req: AuthorizeRequest{DeleteTrustedCertificate: &DeleteTrustedCertificate{}}, want: "no certificate"},
		{
			name: "a delete with two certificates",
			req: AuthorizeRequest{DeleteTrustedCertificate: &DeleteTrustedCertificate{
				Darwin:            &DeleteDarwinCertificate{Certificate: testCertificate()},
				DarwinAdHocBinary: del.DarwinAdHocBinary,
			}},
			want: "more than one certificate",
		},
	}
	for _, tc := range invalid {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			msg, err := NewAuthorizeRequest(tc.req)
			require.ErrorContains(t, err, tc.want)
			assert.Nil(t, msg)
		})
	}
}
