// Package filepair provides a Caddy certificate manager which reads a PEM
// certificate chain and private key from separate, fixed filesystem paths.
package filepair

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/certmagic"
)

func init() {
	caddy.RegisterModule(FilePair{})
}

// FilePair reads the current certificate and key on every manager lookup.
// Names is an allowlist; entries may be exact DNS names or one-label wildcards.
type FilePair struct {
	Names []string `json:"names,omitempty"`
	Cert  string   `json:"cert,omitempty"`
	Key   string   `json:"key,omitempty"`
}

func (FilePair) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.get_certificate.file_pair",
		New: func() caddy.Module { return new(FilePair) },
	}
}

func (f *FilePair) Provision(caddy.Context) error {
	if len(f.Names) == 0 {
		return fmt.Errorf("at least one name is required")
	}
	if f.Cert == "" || f.Key == "" {
		return fmt.Errorf("cert and key paths are required")
	}
	for _, name := range f.Names {
		if name == "" || strings.ContainsAny(name, "/\\") {
			return fmt.Errorf("invalid certificate name %q", name)
		}
		if strings.Contains(name, "*") && (!strings.HasPrefix(name, "*.") || strings.Count(name, "*") != 1) {
			return fmt.Errorf("invalid wildcard certificate name %q", name)
		}
	}
	return nil
}

func (f FilePair) GetCertificate(_ context.Context, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
	if !matchesAny(name, f.Names) {
		return nil, fmt.Errorf("server name %q is not allowed by file_pair", hello.ServerName)
	}

	certPEM, err := os.ReadFile(f.Cert)
	if err != nil {
		return nil, fmt.Errorf("reading certificate chain: %w", err)
	}
	keyPEM, err := os.ReadFile(f.Key)
	if err != nil {
		return nil, fmt.Errorf("reading private key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("loading certificate and key: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parsing leaf certificate: %w", err)
	}
	if err := leaf.VerifyHostname(name); err != nil {
		return nil, fmt.Errorf("certificate does not cover %q: %w", name, err)
	}
	pair.Leaf = leaf
	return &pair, nil
}

func matchesAny(name string, patterns []string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, raw := range patterns {
		pattern := strings.TrimSuffix(strings.ToLower(raw), ".")
		if name == pattern {
			return true
		}
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:]
			prefix := strings.TrimSuffix(name, suffix)
			if prefix != name && prefix != "" && !strings.Contains(prefix, ".") {
				return true
			}
		}
	}
	return false
}

// UnmarshalCaddyfile supports:
//
//	get_certificate file_pair {
//	    names *.example.com example.com
//	    cert /shared/example.crt
//	    key /shared/example.key
//	}
func (f *FilePair) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		for nesting := d.Nesting(); d.NextBlock(nesting); {
			switch d.Val() {
			case "names":
				if !d.NextArg() {
					return d.ArgErr()
				}
				f.Names = append(f.Names, d.Val())
				for d.NextArg() {
					f.Names = append(f.Names, d.Val())
				}
			case "cert":
				if !d.NextArg() {
					return d.ArgErr()
				}
				f.Cert = d.Val()
				if d.NextArg() {
					return d.ArgErr()
				}
			case "key":
				if !d.NextArg() {
					return d.ArgErr()
				}
				f.Key = d.Val()
				if d.NextArg() {
					return d.ArgErr()
				}
			default:
				return d.Errf("unknown file_pair option %q", d.Val())
			}
		}
	}
	return nil
}

var (
	_ certmagic.Manager     = (*FilePair)(nil)
	_ caddy.Provisioner     = (*FilePair)(nil)
	_ caddyfile.Unmarshaler = (*FilePair)(nil)
)
