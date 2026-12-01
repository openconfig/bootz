// Copyright 2026 Google LLC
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

package main

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	ownercertificate "github.com/openconfig/bootz/common/owner_certificate"
	ownershipvoucher "github.com/openconfig/bootz/common/ownership_voucher"
	"github.com/openconfig/bootz/common/signature"
	"go.mozilla.org/pkcs7"
)

func signOV(t *testing.T, inner ownershipvoucher.OVInner, vendorCert *x509.Certificate, vendorKey crypto.PrivateKey) []byte {
	t.Helper()
	ovBytes, err := json.Marshal(&ownershipvoucher.OwnershipVoucher{OV: inner})
	if err != nil {
		t.Fatalf("failed to marshal OV: %v", err)
	}
	sd, err := pkcs7.NewSignedData(ovBytes)
	if err != nil {
		t.Fatalf("failed to create signed data: %v", err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.AddSigner(vendorCert, vendorKey, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatalf("failed to add signer: %v", err)
	}
	signed, err := sd.Finish()
	if err != nil {
		t.Fatalf("failed to finish signed data: %v", err)
	}
	return signed
}

func TestValidateArtifacts(t *testing.T) {
	const serial = "123A"

	vendorCA, vendorKey, err := ownercertificate.NewRSACertificate("Vendor CA", "", nil, nil)
	if err != nil {
		t.Fatalf("failed to generate vendor CA: %v", err)
	}
	pdc, pdcKey, err := ownercertificate.NewRSACertificate("Pinned Domain Cert", "", nil, nil)
	if err != nil {
		t.Fatalf("failed to generate PDC: %v", err)
	}
	ocCert, ocKey, err := ownercertificate.NewRSACertificate("Owner Cert", "", pdc, pdcKey)
	if err != nil {
		t.Fatalf("failed to generate OC: %v", err)
	}
	ocCMS, err := ownercertificate.GenerateCMS(ocCert, ocKey)
	if err != nil {
		t.Fatalf("failed to generate OC CMS: %v", err)
	}

	payload := []byte("bootstrap-data-payload")
	rawSig, err := signature.Sign(ocKey, payload)
	if err != nil {
		t.Fatalf("failed to sign payload: %v", err)
	}
	sigB64 := base64.StdEncoding.EncodeToString(rawSig)

	now := time.Now().UTC()
	validInner := func() ownershipvoucher.OVInner {
		return ownershipvoucher.OVInner{
			CreatedOn:        now.Add(-time.Hour).Format(time.RFC3339),
			ExpiresOn:        now.Add(time.Hour).Format(time.RFC3339),
			Assertion:        ownershipvoucher.AssertionVerified,
			SerialNumber:     serial,
			PinnedDomainCert: pdc.Raw,
		}
	}

	tests := []struct {
		name    string
		mutate  func(*ownershipvoucher.OVInner)
		wantErr string
	}{
		{
			name:   "valid voucher",
			mutate: func(*ownershipvoucher.OVInner) {},
		},
		{
			name: "expired voucher",
			mutate: func(ov *ownershipvoucher.OVInner) {
				ov.CreatedOn = now.Add(-48 * time.Hour).Format(time.RFC3339)
				ov.ExpiresOn = now.Add(-24 * time.Hour).Format(time.RFC3339)
			},
			wantErr: "expired",
		},
		{
			name: "post-dated voucher",
			mutate: func(ov *ownershipvoucher.OVInner) {
				ov.CreatedOn = now.Add(24 * time.Hour).Format(time.RFC3339)
				ov.ExpiresOn = now.Add(48 * time.Hour).Format(time.RFC3339)
			},
			wantErr: "in the future",
		},
		{
			name: "malformed expires-on",
			mutate: func(ov *ownershipvoucher.OVInner) {
				ov.ExpiresOn = "not-a-date"
			},
			wantErr: "invalid ownership voucher expires-on",
		},
		{
			name: "unknown assertion",
			mutate: func(ov *ownershipvoucher.OVInner) {
				ov.Assertion = "totally-not-an-rfc8366-enum"
			},
			wantErr: "assertion",
		},
		{
			name: "non-verified assertion rejected by client policy",
			mutate: func(ov *ownershipvoucher.OVInner) {
				ov.Assertion = ownershipvoucher.AssertionLogged
			},
			wantErr: "assertion",
		},
		{
			name: "domain-cert-revocation-checks true fails closed",
			mutate: func(ov *ownershipvoucher.OVInner) {
				ov.DomainCertRevocationChecks = true
			},
			wantErr: "domain-cert-revocation-checks",
		},
		{
			name: "serial number mismatch",
			mutate: func(ov *ownershipvoucher.OVInner) {
				ov.SerialNumber = "WRONG"
			},
			wantErr: "does not match expected",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inner := validInner()
			tc.mutate(&inner)
			ovCMS := signOV(t, inner, vendorCA, vendorKey)

			err := validateArtifacts(serial, ovCMS, ocCMS, payload, sigB64)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("validateArtifacts() unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validateArtifacts() succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("validateArtifacts() error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}
