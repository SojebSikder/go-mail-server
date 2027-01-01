package mta

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/emersion/go-msgauth/dkim"
)

// signedHeaders are covered by the DKIM signature. Listing a header that is
// absent is allowed and prevents it being added later.
var signedHeaders = []string{
	"From", "Reply-To", "To", "Cc", "Subject", "Date", "Message-ID",
	"In-Reply-To", "References", "MIME-Version", "Content-Type", "Content-Transfer-Encoding",
}

// DKIMSigner signs outbound messages for one domain.
type DKIMSigner struct {
	Domain   string
	Selector string
	key      crypto.Signer
	keyPEM   string // source of a database key, to notice a replaced key
}

// LoadDKIMSigner reads a PEM private key (PKCS#8 or PKCS#1, RSA or Ed25519).
func LoadDKIMSigner(path, domain, selector string) (*DKIMSigner, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseDKIMSigner(data, domain, selector)
}

// ParseDKIMSigner builds a signer from a PEM private key.
func ParseDKIMSigner(pemData []byte, domain, selector string) (*DKIMSigner, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("no PEM block in DKIM key")
	}
	var key crypto.Signer
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("unsupported DKIM key type")
		}
		key = s
	} else if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else {
		return nil, fmt.Errorf("parse DKIM key: %w", err)
	}
	return &DKIMSigner{Domain: domain, Selector: selector, key: key}, nil
}

// Sign returns raw with a DKIM-Signature header prepended.
func (d *DKIMSigner) Sign(raw []byte) ([]byte, error) {
	var out bytes.Buffer
	err := dkim.Sign(&out, bytes.NewReader(raw), &dkim.SignOptions{
		Domain:                 d.Domain,
		Selector:               d.Selector,
		Signer:                 d.key,
		HeaderKeys:             signedHeaders,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
	})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// GenerateDKIMKey writes a new RSA-2048 key to path (refusing to overwrite)
// and returns the TXT record value to publish at <selector>._domainkey.
func GenerateDKIMKey(path string) (string, error) {
	keyPEM, rec, err := GenerateDKIMKeyPEM()
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(keyPEM); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return rec, nil
}

// GenerateDKIMKeyPEM creates an RSA-2048 key and returns it PEM-encoded
// together with its TXT record value.
func GenerateDKIMKeyPEM() ([]byte, string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	rec, err := DKIMRecord(key.Public())
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), rec, nil
}

// DKIMRecord formats the DNS TXT record for a public key.
func DKIMRecord(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return "", err
		}
		return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), nil
	case ed25519.PublicKey:
		return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(k), nil
	}
	return "", errors.New("unsupported key type")
}

// PublicRecord returns the TXT record for the loaded key.
func (d *DKIMSigner) PublicRecord() (string, error) {
	return DKIMRecord(d.key.Public())
}
