// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

// KeyID names the development signing key in its JWKS and in minted tokens.
const KeyID = "dev-oidc"

// main serves the development OIDC issuer over HTTPS.
func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "dev-oidc:", err)
		os.Exit(1)
	}
}

// run publishes discovery and JWKS documents for one RSA signing key.
func run(_ context.Context, arguments []string) error {
	flags := flag.NewFlagSet("dev-oidc", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	listen := flags.String("listen", "127.0.0.1:9444", "HTTPS listen address")
	issuer := flags.String("issuer", "https://127.0.0.1:9444", "issuer URL")
	signingKey := flags.String("signing-key", "", "PEM RSA private key used to sign ID tokens")
	certificate := flags.String("certificate", "", "TLS certificate")
	key := flags.String("key", "", "TLS private key")
	if err := flags.Parse(arguments); err != nil {
		return fmt.Errorf("parse arguments: %w", err)
	}
	if *signingKey == "" || *certificate == "" || *key == "" {
		return errors.New("signing-key, certificate, and key are required")
	}
	encoded, err := os.ReadFile(*signingKey)
	if err != nil {
		return fmt.Errorf("read signing key: %w", err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil {
		return errors.New("signing key is not PEM")
	}
	raw, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		raw, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if err != nil {
		return fmt.Errorf("parse signing key: %w", err)
	}
	private, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		return fmt.Errorf("import signing key: %w", err)
	}
	public, err := private.PublicKey()
	if err != nil {
		return fmt.Errorf("derive public key: %w", err)
	}
	if err := errors.Join(public.Set(jwk.KeyIDKey, KeyID), public.Set(jwk.AlgorithmKey, jwa.RS256()), public.Set(jwk.KeyUsageKey, "sig")); err != nil {
		return fmt.Errorf("describe public key: %w", err)
	}
	keys := jwk.NewSet()
	if err := keys.AddKey(public); err != nil {
		return fmt.Errorf("build key set: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{
			"issuer": *issuer, "jwks_uri": *issuer + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"}, "response_types_supported": []string{"id_token"},
			"subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("GET /keys", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(keys)
	})
	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := server.ListenAndServeTLS(*certificate, *key); err != nil {
		return fmt.Errorf("serve OIDC issuer: %w", err)
	}
	return nil
}
