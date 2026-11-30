package certrenewal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// ★★★ A HAND-IN IS SIGNED BY THE DEPLOYMENT'S ROOT, NOT CARRIED BY A TOKEN (measured 2026-11-26 on a lab whose clocks
// were moved forward). The minting machine handed its renewals to the control plane with the operator's API token,
// which -bootstrap-admin minted with no expiry of its own and so lasted the control plane's default of ninety days.
// A one-year certificate is due for renewal some 243 days after it was issued: every renewal was signed, then refused
// with 401, no other machine received one, and at the end of the year every Region served expired certificates —
// the first machine's too, because the deployment's administration answers from whichever machine leads.
//
// The machine that signs the renewals holds the deployment's root key (it signs the root's revocation list every
// hour), and every control plane holds the root's certificate. So the hand-in is signed with that key and checked
// against that certificate: nothing in it expires before the certificates it carries, nothing in it opens anything
// but the hand-in, and a replay hands in what was already handed in — a renewal is kept only where it lasts longer,
// and a withdrawal is kept for good either way.

// HandInSignatureHeader carries the deployment root's signature over the body of a hand-in.
const HandInSignatureHeader = "X-Dsse-Deployment-Signature"

// handInDomain separates a hand-in's signature from anything else the root signs.
const handInDomain = "dsse deployment certificate hand-in v1\n"

func handInDigest(body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(handInDomain))
	h.Write(body)
	return h.Sum(nil)
}

// SignHandIn signs a hand-in's body with the deployment root's key, which must be the key of root. It answers the
// value of HandInSignatureHeader.
func SignHandIn(root *x509.Certificate, key crypto.Signer, body []byte) (string, error) {
	if root == nil || key == nil {
		return "", errors.New("signing a hand-in needs the deployment's root and its key")
	}
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(root.PublicKey) {
		return "", errors.New("the key is not the deployment root's")
	}
	switch key.Public().(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
	default:
		return "", fmt.Errorf("a hand-in is signed with an ECDSA or RSA root key, and this root's key is %T", key.Public())
	}
	sig, err := key.Sign(rand.Reader, handInDigest(body), crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("sign the hand-in: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyHandIn says whether signature, the value of HandInSignatureHeader, is one of roots' over body. Only an
// authority among roots counts.
// HandInSignatureIsOne says whether a header value could be a signature at all: present, base64, and no longer
// than a signature is. It is asked before a request's body is read, so that a request nobody signed is answered
// without the body being waited for.
func HandInSignatureIsOne(signature string) error {
	signature = strings.TrimSpace(signature)
	if signature == "" {
		return errors.New("the hand-in carries no signature of the deployment's root")
	}
	if len(signature) > 1024 {
		return errors.New("the hand-in's signature is longer than a signature is")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) == 0 {
		return errors.New("the hand-in's signature is not base64")
	}
	return nil
}

func VerifyHandIn(roots []*x509.Certificate, body []byte, signature string) error {
	signature = strings.TrimSpace(signature)
	if signature == "" {
		return errors.New("the hand-in carries no signature of the deployment's root")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return errors.New("the hand-in's signature is not base64")
	}
	digest := handInDigest(body)
	authorities := 0
	for _, root := range roots {
		if root == nil || !root.IsCA {
			continue
		}
		authorities++
		switch pub := root.PublicKey.(type) {
		case *ecdsa.PublicKey:
			if ecdsa.VerifyASN1(pub, digest, sig) {
				return nil
			}
		case *rsa.PublicKey:
			if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig) == nil {
				return nil
			}
		}
	}
	if authorities == 0 {
		return errors.New("no authority to check the hand-in against")
	}
	return errors.New("the hand-in is not signed by the deployment's root")
}
