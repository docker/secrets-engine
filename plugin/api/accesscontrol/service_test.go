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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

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
}
