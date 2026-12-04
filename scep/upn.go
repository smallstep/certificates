package scep

import (
	"crypto/x509"
	"encoding/asn1"
	"unicode/utf8"
)

var (
	oidExtensionSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidUserPrincipalName       = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
)

// otherName is the GeneralName otherName form, RFC 5280 section 4.2.1.6.
type otherName struct {
	TypeID asn1.ObjectIdentifier
	Value  asn1.RawValue `asn1:"tag:0,explicit"`
}

// userPrincipalNames returns the Microsoft UPN otherName values in the CSR's
// subjectAltName extension. Go's x509 package does not expose otherName SANs,
// so without this an MDM-requested UPN, such as Intune's
// {{UserPrincipalName}}, never reaches the certificate template.
//
// A malformed extension or value is skipped rather than reported: the CSR has
// already been parsed by the standard library, and a UPN we cannot read must
// not fail an enrollment that succeeded before UPNs were read at all.
func userPrincipalNames(csr *x509.CertificateRequest) []string {
	var upns []string
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(oidExtensionSubjectAltName) {
			continue
		}

		var seq asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &seq); err != nil || len(rest) > 0 || !seq.IsCompound || seq.Tag != asn1.TagSequence {
			continue
		}

		for b := seq.Bytes; len(b) > 0; {
			var gn asn1.RawValue
			var err error
			if b, err = asn1.Unmarshal(b, &gn); err != nil {
				break
			}
			if gn.Class != asn1.ClassContextSpecific || gn.Tag != 0 {
				continue // not an otherName
			}

			var on otherName
			if _, err := asn1.UnmarshalWithParams(gn.FullBytes, &on, "tag:0"); err != nil {
				continue
			}
			if !on.TypeID.Equal(oidUserPrincipalName) {
				continue
			}

			// The UPN is a UTF8String (MS-WCCE 2.2.2.7.7.4).
			var v asn1.RawValue
			if rest, err := asn1.Unmarshal(on.Value.Bytes, &v); err != nil || len(rest) > 0 ||
				v.Class != asn1.ClassUniversal || v.Tag != asn1.TagUTF8String || len(v.Bytes) == 0 || !utf8.Valid(v.Bytes) {
				continue
			}
			upns = append(upns, string(v.Bytes))
		}
	}
	return upns
}
