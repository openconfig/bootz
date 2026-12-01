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

package ownershipvoucher

import (
	"bytes"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	ownercertificate "github.com/openconfig/bootz/common/owner_certificate"
)

var (
	wantSerial = "123A"
)

// Tests that a new OV can be created and it can be unpacked and verified.
func TestEndToEndJSON(t *testing.T) {
	pdc, _, err := ownercertificate.NewRSACertificate("Pinned Domain Cert", "", nil, nil)
	if err != nil {
		t.Fatalf("unable to generate PDC: %v", err)
	}
	vendorca, vendorcaPrivateKey, err := ownercertificate.NewRSACertificate("Vendor Certificate Authority", "", nil, nil)
	if err != nil {
		t.Fatalf("unable to generate Vendor CA: %v", err)
	}

	ov, err := NewOwnershipVoucher("json", wantSerial, pdc, vendorca, vendorcaPrivateKey)
	if err != nil {
		t.Errorf("unable to generate ownership voucher: err = %v, want nil", err)
	}

	vendorCAPool := x509.NewCertPool()
	vendorCAPool.AddCert(vendorca)

	got, err := Unmarshal(ov, vendorCAPool)
	if err != nil {
		t.Errorf("VerifyAndUnmarshal err = %v, want nil", err)
	}

	if !bytes.Equal(got.OV.PinnedDomainCert, pdc.Raw) {
		t.Errorf("got PDC = %v, want %v", got.OV.PinnedDomainCert, pdc.Raw)
	}
	if gotSerial := got.OV.SerialNumber; gotSerial != wantSerial {
		t.Errorf("got serial = %v, want %v", gotSerial, wantSerial)
	}
	if err := got.Validate(ValidateOptions{ExpectedSerialNumber: wantSerial}); err != nil {
		t.Errorf("Validate() err = %v, want nil", err)
	}
}

func TestEndToEndXML(t *testing.T) {
	pdc, _, err := ownercertificate.NewRSACertificate("Pinned Domain Cert", "", nil, nil)
	if err != nil {
		t.Fatalf("unable to generate PDC: %v", err)
	}
	vendorca, vendorcaPrivateKey, err := ownercertificate.NewRSACertificate("Vendor Certificate Authority", "", nil, nil)
	if err != nil {
		t.Fatalf("unable to generate Vendor CA: %v", err)
	}

	ov, err := NewOwnershipVoucher("xml", wantSerial, pdc, vendorca, vendorcaPrivateKey)
	if err != nil {
		t.Errorf("unable to generate ownership voucher: err = %v, want nil", err)
	}

	vendorCAPool := x509.NewCertPool()
	vendorCAPool.AddCert(vendorca)

	got, err := Unmarshal(ov, vendorCAPool)
	if err != nil {
		t.Errorf("VerifyAndUnmarshal err = %v, want nil", err)
	}
	// Don't check the PDC here as XML encoding doesn't nicely encode it in base64 as json does.
	// All we really care about is the serial number anyway.
	if gotSerial := got.OV.SerialNumber; gotSerial != wantSerial {
		t.Errorf("got serial = %v, want %v", gotSerial, wantSerial)
	}
	if err := got.Validate(ValidateOptions{ExpectedSerialNumber: wantSerial}); err != nil {
		t.Errorf("Validate() err = %v, want nil", err)
	}
}

func TestValidate(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	validOV := func() *OwnershipVoucher {
		return &OwnershipVoucher{
			OV: OVInner{
				CreatedOn:        now.Add(-time.Hour).Format(time.RFC3339),
				ExpiresOn:        now.Add(time.Hour).Format(time.RFC3339),
				Assertion:        AssertionVerified,
				SerialNumber:     wantSerial,
				PinnedDomainCert: []byte("dummy-pdc-der"),
			},
		}
	}

	tests := []struct {
		name    string
		ov      func() *OwnershipVoucher
		opts    ValidateOptions
		wantErr string
	}{
		{
			name: "valid voucher",
			ov:   validOV,
			opts: ValidateOptions{
				ExpectedSerialNumber: wantSerial,
				Now:                  now,
			},
		},
		{
			name: "valid voucher without expires-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.ExpiresOn = ""
				return ov
			},
			opts: ValidateOptions{
				ExpectedSerialNumber: wantSerial,
				Now:                  now,
			},
		},
		{
			name: "valid voucher created at exact current time",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.CreatedOn = now.Format(time.RFC3339)
				return ov
			},
			opts: ValidateOptions{
				ExpectedSerialNumber: wantSerial,
				Now:                  now,
			},
		},
		{
			name: "valid logged assertion under default policy",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.Assertion = AssertionLogged
				return ov
			},
			opts: ValidateOptions{Now: now},
		},
		{
			name: "valid proximity assertion under default policy",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.Assertion = AssertionProximity
				return ov
			},
			opts: ValidateOptions{Now: now},
		},
		{
			name:    "nil voucher",
			ov:      func() *OwnershipVoucher { return nil },
			opts:    ValidateOptions{Now: now},
			wantErr: "nil",
		},
		{
			name: "missing serial-number",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.SerialNumber = ""
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "missing serial-number",
		},
		{
			name: "mismatched serial-number",
			ov:   validOV,
			opts: ValidateOptions{
				ExpectedSerialNumber: "OTHER",
				Now:                  now,
			},
			wantErr: "does not match expected",
		},
		{
			name: "missing created-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.CreatedOn = ""
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "missing created-on",
		},
		{
			name: "malformed created-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.CreatedOn = "not-a-timestamp"
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "invalid ownership voucher created-on",
		},
		{
			name: "future created-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.CreatedOn = now.Add(time.Second).Format(time.RFC3339)
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "in the future",
		},
		{
			name: "malformed expires-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.ExpiresOn = "not-a-timestamp"
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "invalid ownership voucher expires-on",
		},
		{
			name: "expires-on before created-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.ExpiresOn = now.Add(-2 * time.Hour).Format(time.RFC3339)
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "not after created-on",
		},
		{
			name: "expired voucher",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.ExpiresOn = now.Add(-time.Second).Format(time.RFC3339)
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "expired",
		},
		{
			name: "voucher expiring at exact current time",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.ExpiresOn = now.Format(time.RFC3339)
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "expired",
		},
		{
			name: "empty assertion",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.Assertion = ""
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "assertion",
		},
		{
			name: "unknown assertion",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.Assertion = "totally-not-an-rfc8366-enum"
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "assertion",
		},
		{
			name: "assertion disallowed by strict policy",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.Assertion = AssertionLogged
				return ov
			},
			opts: ValidateOptions{
				Now:               now,
				AllowedAssertions: []string{AssertionVerified},
			},
			wantErr: "assertion",
		},
		{
			name: "missing pinned-domain-cert",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.PinnedDomainCert = nil
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "missing pinned-domain-cert",
		},
		{
			name: "domain-cert-revocation-checks true fails closed by default",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.DomainCertRevocationChecks = true
				return ov
			},
			opts:    ValidateOptions{Now: now},
			wantErr: "domain-cert-revocation-checks",
		},
		{
			name: "domain-cert-revocation-checks true permitted when caller handles revocation",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.DomainCertRevocationChecks = true
				return ov
			},
			opts: ValidateOptions{
				Now:                             now,
				AllowDomainCertRevocationChecks: true,
			},
		},
		{
			name: "skip time validation allows past expires-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.CreatedOn = now.Add(-2 * time.Hour).Format(time.RFC3339)
				ov.OV.ExpiresOn = now.Add(-time.Hour).Format(time.RFC3339)
				return ov
			},
			opts: ValidateOptions{
				Now:                now,
				SkipTimeValidation: true,
			},
		},
		{
			name: "skip time validation allows future created-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.CreatedOn = now.Add(time.Hour).Format(time.RFC3339)
				ov.OV.ExpiresOn = now.Add(2 * time.Hour).Format(time.RFC3339)
				return ov
			},
			opts: ValidateOptions{
				Now:                now,
				SkipTimeValidation: true,
			},
		},
		{
			name: "skip time validation still rejects expires-on before created-on",
			ov: func() *OwnershipVoucher {
				ov := validOV()
				ov.OV.CreatedOn = now.Add(2 * time.Hour).Format(time.RFC3339)
				ov.OV.ExpiresOn = now.Add(time.Hour).Format(time.RFC3339)
				return ov
			},
			opts: ValidateOptions{
				Now:                now,
				SkipTimeValidation: true,
			},
			wantErr: "not after created-on",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.ov().Validate(tc.opts)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("Validate() unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Validate() error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}
