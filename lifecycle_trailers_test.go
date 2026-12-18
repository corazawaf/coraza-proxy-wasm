// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm/proxytest"
	"github.com/tetratelabs/proxy-wasm-go-sdk/proxywasm/types"
)

// When no WAF is resolved for the authority, OnHttpRequestHeaders returns early without a
// transaction or a logger. The host still calls the trailers callbacks of the stream (gRPC always
// ends its responses with trailers), and they must not touch the missing logger.
func TestTrailersWithoutResolvedWAF(t *testing.T) {
	vmTest(t, func(t *testing.T, vm types.VMContext) {
		// No default WAF: only foo.example.com resolves one.
		conf := `{"directives_map": {"rs1": ["SecRuleEngine On"]}, "per_authority_directives": {"foo.example.com": "rs1"}}`
		host, reset := proxytest.NewHostEmulator(proxytest.
			NewEmulatorOption().
			WithVMContext(vm).
			WithPluginConfiguration([]byte(conf)))
		defer reset()

		require.Equal(t, types.OnPluginStartStatusOK, host.StartPlugin())

		id := host.InitializeHttpContext()
		require.Equal(t, types.ActionContinue, host.CallOnRequestHeaders(id, [][2]string{
			{":path", "/"},
			{":method", "POST"},
			{":authority", "bar.example.com"},
		}, false))
		require.Equal(t, types.ActionContinue, host.CallOnRequestTrailers(id, [][2]string{{"x-trailer", "1"}}))
		require.Equal(t, types.ActionContinue, host.CallOnResponseHeaders(id, [][2]string{
			{":status", "200"},
			{"content-type", "application/grpc"},
		}, false))
		require.Equal(t, types.ActionContinue, host.CallOnResponseTrailers(id, [][2]string{{"grpc-status", "0"}}))
		host.CompleteHttpContext(id)

		require.Nil(t, host.GetSentLocalResponse(id))
	})
}
