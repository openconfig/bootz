// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package ownershipvoucher provides helper functions for generating, parsing and verifying ownership vouchers.
package ownershipvoucher

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"slices"
	"time"

	"go.mozilla.org/pkcs7"
)

// RFC 8366 Section 5.3 voucher assertion values.
const (
	AssertionVerified  = "verified"
	AssertionLogged    = "logged"
	AssertionProximity = "proximity"
)

// ValidateOptions configures semantic validation of an OwnershipVoucher per
// RFC 8366 Section 5.3 and RFC 8572 Section 5.4.
type ValidateOptions struct {
	// ExpectedSerialNumber, if non-empty, must match the voucher's serial-number.
	ExpectedSerialNumber string
	// Now is the reference time used to check created-on and expires-on.
	// If zero, time.Now() is used.
	Now time.Time
	// AllowedAssertions lists the RFC 8366 assertion values accepted by local policy.
	// If empty, all RFC 8366 assertion values ("verified", "logged", "proximity")
	// are permitted.
	AllowedAssertions []string
	// AllowDomainCertRevocationChecks permits vouchers with
	// domain-cert-revocation-checks set to true. Callers that set this to true
	// must perform CRL/OCSP revocation verification on the PDC/OC chain before
	// trusting the owner certificate (RFC 8572 Section 5.4). When false (the
	// default), Validate fails closed if domain-cert-revocation-checks is true.
	AllowDomainCertRevocationChecks bool
	// SkipTimeValidation disables checking created-on and expires-on against
	// Now, while still validating timestamp syntax and expires-on > created-on.
	// This supports devices without a reliable clock during early bootstrap
	// (RFC 8572 Section 5.4; see also RFC 8366 Section 7.1).
	SkipTimeValidation bool
}

// OwnershipVoucher defines the ownership voucher. See https://www.rfc-editor.org/rfc/rfc8366.html.
type OwnershipVoucher struct {
	OV OVInner `json:"ietf-voucher:voucher"`
}

// OVInner defines the ownership voucher inner structure.
type OVInner struct {
	XMLName                    xml.Name `xml:"voucher"`
	CreatedOn                  string   `json:"created-on" xml:"created-on"`
	ExpiresOn                  string   `json:"expires-on" xml:"expires-on"`
	Assertion                  string   `json:"assertion" xml:"assertion"`
	SerialNumber               string   `json:"serial-number" xml:"serial-number"`
	PinnedDomainCert           []byte   `json:"pinned-domain-cert" xml:"pinned-domain-cert"`
	DomainCertRevocationChecks bool     `json:"domain-cert-revocation-checks" xml:"domain-cert-revocation-checks"`
}

// Unmarshal unmarshals the contents of an ownership voucher. If a certPool is provided, it is used to verify the contents.
func Unmarshal(in []byte, certPool *x509.CertPool) (*OwnershipVoucher, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("ownership voucher is empty")
	}
	p7, err := pkcs7.Parse(in)
	if err != nil {
		return nil, fmt.Errorf("unable to parse into pkcs7 format: %v", err)
	}
	ov := &OwnershipVoucher{}
	jsonErr := json.Unmarshal(p7.Content, ov)
	if jsonErr != nil {
		xmlErr := xml.Unmarshal(p7.Content, &ov.OV)
		if xmlErr != nil {
			return nil, fmt.Errorf("failed unmarshalling ownership voucher in json or xml format: json err: %v, xml err: %v", jsonErr, xmlErr)
		}
	}
	if certPool != nil {
		if err = p7.VerifyWithChain(certPool); err != nil {
			return nil, fmt.Errorf("failed to verify ownership voucher: %v", err)
		}
	}
	return ov, nil
}

// Validate checks the semantic fields of an OwnershipVoucher against RFC 8366
// Section 5.3 and RFC 8572 Section 5.4: serial-number, created-on, expires-on,
// assertion, pinned-domain-cert, and domain-cert-revocation-checks.
func (ov *OwnershipVoucher) Validate(opts ValidateOptions) error {
	if ov == nil {
		return fmt.Errorf("ownership voucher is nil")
	}
	now := opts.Now
	if !opts.SkipTimeValidation && now.IsZero() {
		now = time.Now()
	}

	if ov.OV.SerialNumber == "" {
		return fmt.Errorf("ownership voucher missing serial-number")
	}
	if opts.ExpectedSerialNumber != "" && ov.OV.SerialNumber != opts.ExpectedSerialNumber {
		return fmt.Errorf("ownership voucher serial-number %q does not match expected %q", ov.OV.SerialNumber, opts.ExpectedSerialNumber)
	}

	if ov.OV.CreatedOn == "" {
		return fmt.Errorf("ownership voucher missing created-on")
	}
	createdOn, err := time.Parse(time.RFC3339, ov.OV.CreatedOn)
	if err != nil {
		return fmt.Errorf("invalid ownership voucher created-on %q: %w", ov.OV.CreatedOn, err)
	}
	if !opts.SkipTimeValidation && now.Before(createdOn) {
		return fmt.Errorf("ownership voucher created-on %s is in the future (now: %s)", createdOn.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}

	if ov.OV.ExpiresOn != "" {
		expiresOn, err := time.Parse(time.RFC3339, ov.OV.ExpiresOn)
		if err != nil {
			return fmt.Errorf("invalid ownership voucher expires-on %q: %w", ov.OV.ExpiresOn, err)
		}
		if !expiresOn.After(createdOn) {
			return fmt.Errorf("ownership voucher expires-on %s is not after created-on %s", expiresOn.UTC().Format(time.RFC3339), createdOn.UTC().Format(time.RFC3339))
		}
		if !opts.SkipTimeValidation && !now.Before(expiresOn) {
			return fmt.Errorf("ownership voucher expired on %s (now: %s)", expiresOn.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		}
	}

	allowedAssertions := opts.AllowedAssertions
	if len(allowedAssertions) == 0 {
		allowedAssertions = []string{AssertionVerified, AssertionLogged, AssertionProximity}
	}
	if !slices.Contains(allowedAssertions, ov.OV.Assertion) {
		return fmt.Errorf("ownership voucher assertion %q is not permitted (allowed: %v)", ov.OV.Assertion, allowedAssertions)
	}

	if len(ov.OV.PinnedDomainCert) == 0 {
		return fmt.Errorf("ownership voucher missing pinned-domain-cert")
	}

	if ov.OV.DomainCertRevocationChecks && !opts.AllowDomainCertRevocationChecks {
		return fmt.Errorf("ownership voucher requires domain-cert-revocation-checks, which is not supported")
	}

	return nil
}

// NewOwnershipVoucher generates an ownership voucher signed by the vendor certificate.
func NewOwnershipVoucher(encoding string, deviceSerial string, pdc, vendorCert *x509.Certificate, vendorKey crypto.PrivateKey) ([]byte, error) {
	ov := &OwnershipVoucher{
		OV: OVInner{
			CreatedOn:        time.Now().Format(time.RFC3339),
			ExpiresOn:        time.Now().AddDate(999, 0, 0).Format(time.RFC3339),
			Assertion:        "verified",
			SerialNumber:     deviceSerial,
			PinnedDomainCert: pdc.Raw,
		},
	}
	var ovBytes []byte
	var err error
	switch encoding {
	case "json":
		if ovBytes, err = json.Marshal(ov); err != nil {
			return nil, err
		}
	case "xml":
		if ovBytes, err = xml.Marshal(ov.OV); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported encoding: %v", encoding)
	}
	signedMessage, err := pkcs7.NewSignedData(ovBytes)
	if err != nil {
		return nil, err
	}
	// Override the default SHA1 digest with SHA256.
	signedMessage.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err = signedMessage.AddSigner(vendorCert, vendorKey, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return signedMessage.Finish()
}
