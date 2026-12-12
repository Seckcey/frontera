package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
)

func (r role) purpose() x509.ExtKeyUsage {
	if r.dns != "" {
		return x509.ExtKeyUsageServerAuth
	}
	return x509.ExtKeyUsageClientAuth
}

type extensionRequest struct {
	Type   asn1.ObjectIdentifier
	Values [][]pkix.Extension `asn1:"set"`
}

type requestInfo struct {
	Version    int
	Subject    asn1.RawValue
	PublicKey  asn1.RawValue
	Attributes []extensionRequest `asn1:"tag:0,set"`
}

type signedRequest struct {
	Info      requestInfo
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

func approvedDER(r role, key *ecdsa.PublicKey, signature []byte) ([]byte, error) {
	name := pkix.RDNSequence{{{
		Type:  asn1.ObjectIdentifier{2, 5, 4, 3}, // commonName
		Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(r.stem)},
	}}}
	subject, err := asn1.Marshal(name)
	if err != nil {
		return nil, err
	}
	publicKey, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	eku := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2} // clientAuth
	if r.dns != "" {
		eku[len(eku)-1] = 1 // serverAuth
	}
	purpose, err := asn1.Marshal([]asn1.ObjectIdentifier{eku})
	if err != nil {
		return nil, err
	}
	extensions := []pkix.Extension{
		{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x00}},             // CA:FALSE
		{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x02, 0x07, 0x80}}, // digitalSignature
		{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: purpose},
	}
	if r.dns != "" {
		san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(r.dns)}})
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: san})
	}
	return asn1.Marshal(signedRequest{
		Info: requestInfo{
			Subject:   asn1.RawValue{FullBytes: subject},
			PublicKey: asn1.RawValue{FullBytes: publicKey},
			Attributes: []extensionRequest{{
				Type:   asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}, // extensionRequest
				Values: [][]pkix.Extension{extensions},
			}},
		},
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, // ecdsa-with-SHA256
		Signature: asn1.BitString{Bytes: signature, BitLength: len(signature) * 8},
	})
}

func checkRequest(data []byte, r role) (*ecdsa.PublicKey, [32]byte, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(block.Headers) != 0 ||
		!bytes.Equal(pem.EncodeToMemory(block), data) {
		return nil, [32]byte{}, errRequest
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || request.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return nil, [32]byte{}, errRequest
	}
	key, ok := request.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, [32]byte{}, errRequest
	}
	// Compare the complete signed profile emitted by prepare_identity.py. The
	// parsed request alone can omit unexpected attributes and general names.
	canonical, err := approvedDER(r, key, request.Signature)
	if err != nil || !bytes.Equal(block.Bytes, canonical) || request.CheckSignature() != nil {
		return nil, [32]byte{}, errRequest
	}
	return key, sha256.Sum256(request.RawSubjectPublicKeyInfo), nil
}
