package main

import "testing"

func TestParseCertChainBundle(t *testing.T) {
	chain := parseCertChain(dummyBundlePEM)
	if len(chain) != 4 {
		t.Fatalf("expected 4 certs, got %d", len(chain))
	}
	for i, c := range chain {
		if c.ParseError != "" {
			t.Fatalf("cert %d failed to parse: %s", i+1, c.ParseError)
		}
	}
	if chain[0].Subject == "" || chain[0].IsCA != "false" {
		t.Fatalf("expected leaf cert first, got %+v", chain[0])
	}
	if chain[3].IsCA != "true" || chain[3].Subject != chain[3].Issuer {
		t.Fatalf("expected self-signed root last, got %+v", chain[3])
	}
}

func TestParseCertChainSingle(t *testing.T) {
	chain := parseCertChain(dummyCertPEM)
	if len(chain) != 1 {
		t.Fatalf("expected 1 cert, got %d", len(chain))
	}
}

func TestParseCertChainCSR(t *testing.T) {
	chain := parseCertChain(dummyCSRPEM)
	if len(chain) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(chain))
	}
	c := chain[0]
	if c.ParseError != "" {
		t.Fatalf("CSR failed to parse: %s", c.ParseError)
	}
	if !c.IsCSR {
		t.Fatal("expected IsCSR=true")
	}
	if c.Subject != "CN=test.blub.com" {
		t.Fatalf("unexpected subject: %q", c.Subject)
	}
	if len(c.DNSNames) != 2 || c.DNSNames[0] != "test.blub.com" {
		t.Fatalf("unexpected SAN: %v", c.DNSNames)
	}
	if c.PubKeyAlgo != "RSA 2048 bit" {
		t.Fatalf("unexpected pubkey algo: %q", c.PubKeyAlgo)
	}
}
