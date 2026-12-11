package managed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

func testDeviceKey(key byte) *ecdsa.PrivateKey {
	raw := [32]byte{31: key}
	privateKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw[:])
	if err != nil {
		panic(err)
	}
	return privateKey
}

func testDevicePublicKey(privateKey *ecdsa.PrivateKey) []byte {
	raw, err := privateKey.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return raw
}

func testDeviceFingerprint(key byte) [sha256.Size]byte {
	return sha256.Sum256(testDevicePublicKey(testDeviceKey(key)))
}

func signDeviceProof(t *testing.T, challenge DeviceChallenge, key byte) DeviceProof {
	t.Helper()
	privateKey := testDeviceKey(key)
	digest := sha256.Sum256(challenge.SigningBytes())
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return DeviceProof{PublicKey: testDevicePublicKey(privateKey), Signature: signature}
}

func fixedDeviceChallenge() DeviceChallenge {
	challenge := DeviceChallenge{
		Operation: RenewDeviceProof,
		StaffID:   0x0102030405060708,
		Enrollment: Enrollment{
			Destination: Destination{
				TenantID: 0x1112131415161718,
				ClientID: 0x2122232425262728,
				AgentID:  0x3132333435363738,
			},
			Generation: 0x4142434445464748,
		},
	}
	for i := range challenge.Enrollment.DeviceKeyHash {
		challenge.Enrollment.DeviceKeyHash[i] = byte(0x50 + i)
	}
	for i := range challenge.SessionID {
		challenge.SessionID[i] = byte(0x70 + i)
	}
	for i := range challenge.Nonce {
		challenge.Nonce[i] = byte(0x80 + i)
	}
	return challenge
}

func TestDeviceChallengeSigningBytesGoldenDigest(t *testing.T) {
	// Computed independently over the literal 154-byte transcript.
	const want = "982e0423762bc3872711f163fffffc5b1c29dd1947a40dc979c1545d28430ca9"
	challenge := fixedDeviceChallenge()
	digest := sha256.Sum256(challenge.SigningBytes())
	if got := hex.EncodeToString(digest[:]); got != want {
		t.Fatalf("signing transcript digest = %s, want %s", got, want)
	}
}

func TestDeviceProofFromWindowsCNG(t *testing.T) {
	// Public fixture from a single ephemeral Windows ECDsaCng P-256 key.
	// Windows signed the SHA-256 digest of the literal transcript with this key's fingerprint.
	const publicKeyHex = "0403c50d717b0c4e43ffbf4a4ef4d8a373c1f511b4268b393ca4d2516a435a15b" +
		"99da714eba30d9647129f06ffddbedd325c654dd6a19347a0554d66713c65b43d"
	const signatureHex = "9e6d5af0549a5bb7686ec02bd33b58dbd04c645f1041efcc6b9b92d6490fd0afb7" +
		"5cfc99878664b257124ee69eede41c0580d548fdb79f1ca397fefe4b2ce7d9"
	publicKey, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := hex.DecodeString(signatureHex)
	if err != nil {
		t.Fatal(err)
	}
	challenge := fixedDeviceChallenge()
	challenge.Enrollment.DeviceKeyHash = sha256.Sum256(publicKey)
	const windowsDigest = "ab7a73676688534c130d301a2f77c757f3d2019626731c87ffb1e088bfbfc1c9"
	digest := sha256.Sum256(challenge.SigningBytes())
	if got := hex.EncodeToString(digest[:]); got != windowsDigest {
		t.Fatalf("the Windows fixture transcript digest = %s, want %s", got, windowsDigest)
	}
	proof := DeviceProof{PublicKey: publicKey, Signature: signature}
	if !proof.verifies(challenge) {
		t.Fatal("rejected independently signed Windows CNG proof")
	}
}

func invalidProofs(t *testing.T, challenge DeviceChallenge) []DeviceProof {
	t.Helper()
	valid := signDeviceProof(t, challenge, 1)
	wrongKey := signDeviceProof(t, challenge, 2)
	tampered := slices.Clone(valid.Signature)
	tampered[0] ^= 1
	return []DeviceProof{
		{},
		{PublicKey: valid.PublicKey},
		{PublicKey: valid.PublicKey[:64], Signature: valid.Signature},
		{PublicKey: valid.PublicKey, Signature: valid.Signature[:63]},
		{PublicKey: valid.PublicKey, Signature: append(slices.Clone(valid.Signature), 0)},
		{PublicKey: valid.PublicKey, Signature: make([]byte, 64)},
		{PublicKey: valid.PublicKey, Signature: tampered},
		{PublicKey: valid.PublicKey, Signature: wrongKey.Signature},
		wrongKey,
	}
}

func TestInvalidProofLeavesTicketAndGrantUsable(t *testing.T) {
	var reads atomic.Int32
	b := brokerWithSnapshot(&testClock{}, func(*Snapshot) { reads.Add(1) })
	device := enrolled(destination())
	ticket := connect(t, b, operator, device.Destination)
	for i, proof := range invalidProofs(t, ticket.Challenge) {
		if _, audit := b.Redeem(t.Context(), operator, ticket.Token, proof); audit.Outcome != InvalidDeviceProof {
			t.Fatalf("invalid launch proof %d outcome = %v", i, audit)
		}
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("invalid launch proofs reached the authority, reads = %d", got)
	}
	grant := redeem(t, b, operator, device, ticket)
	for i, proof := range invalidProofs(t, grant.RenewalChallenge) {
		if _, audit := b.Renew(t.Context(), operator, grant.Binding.ID, proof); audit.Outcome != InvalidDeviceProof {
			t.Fatalf("invalid renewal proof %d outcome = %v", i, audit)
		}
	}
	if got := reads.Load(); got != 2 {
		t.Fatalf("invalid renewal proofs reached the authority, reads = %d", got)
	}
	if _, audit := renew(t, b, operator, grant); audit.Outcome != Allowed {
		t.Fatalf("valid renewal after invalid proofs = %v", audit)
	}
}

func TestMalformedPublicKeyWithMatchingFingerprint(t *testing.T) {
	malformed := make([]byte, 65)
	malformed[0] = 4
	b := brokerWithSnapshot(&testClock{}, func(s *Snapshot) {
		s.Endpoint.Enrollment.DeviceKeyHash = sha256.Sum256(malformed)
	})
	ticket := connect(t, b, operator, destination())
	proof := signDeviceProof(t, ticket.Challenge, 1)
	proof.PublicKey = malformed
	if _, audit := b.Redeem(t.Context(), operator, ticket.Token, proof); audit.Outcome != InvalidDeviceProof {
		t.Fatalf("invalid SEC 1 point outcome = %v", audit)
	}
}

func TestProofsCannotCrossTicketsSessionsOrOperations(t *testing.T) {
	b := brokerWithSnapshot(&testClock{}, nil)
	device := enrolled(destination())
	firstTicket := connect(t, b, operator, device.Destination)
	secondTicket := connect(t, b, operator, device.Destination)
	firstLaunch := signDeviceProof(t, firstTicket.Challenge, 1)
	if _, audit := b.Redeem(t.Context(), operator, secondTicket.Token, firstLaunch); audit.Outcome != InvalidDeviceProof {
		t.Fatalf("proof from a different launch outcome = %v", audit)
	}
	first := redeem(t, b, operator, device, firstTicket)
	second := redeem(t, b, operator, device, secondTicket)
	firstRenewal := signDeviceProof(t, first.RenewalChallenge, 1)
	if _, audit := b.Renew(t.Context(), operator, first.Binding.ID, firstLaunch); audit.Outcome != InvalidDeviceProof {
		t.Fatalf("launch proof used for renewal outcome = %v", audit)
	}
	if _, audit := b.Renew(t.Context(), operator, second.Binding.ID, firstRenewal); audit.Outcome != InvalidDeviceProof {
		t.Fatalf("proof from a different session outcome = %v", audit)
	}
	if _, audit := renew(t, b, operator, second); audit.Outcome != Allowed {
		t.Fatalf("correct proof for the second session outcome = %v", audit)
	}
}

func TestConcurrentRenewalConsumesOneChallenge(t *testing.T) {
	var reads atomic.Int32
	b := brokerWithSnapshot(&testClock{}, func(*Snapshot) { reads.Add(1) })
	device := enrolled(destination())
	grant := redeem(t, b, operator, device, connect(t, b, operator, device.Destination))
	proof := signDeviceProof(t, grant.RenewalChallenge, 1)
	const workers = 24
	type result struct {
		Grant
		Outcome
	}
	outcomes := make(chan result, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			next, audit := b.Renew(t.Context(), operator, grant.Binding.ID, proof)
			outcomes <- result{next, audit.Outcome}
		})
	}
	close(start)
	wg.Wait()
	close(outcomes)

	var accepted int
	var next Grant
	for item := range outcomes {
		switch item.Outcome {
		case Allowed:
			accepted++
			next = item.Grant
		case InProgress, InvalidDeviceProof:
		default:
			t.Fatalf("unexpected concurrent renewal outcome = %v", item.Outcome)
		}
	}
	if accepted != 1 || reads.Load() != 3 || next.Binding != grant.Binding ||
		next.RenewalChallenge.Nonce == grant.RenewalChallenge.Nonce {
		t.Fatalf("renewal accepted %d times with %d authority reads and nonce rotation %t",
			accepted, reads.Load(), next.RenewalChallenge.Nonce != grant.RenewalChallenge.Nonce)
	}
	if _, audit := b.Renew(t.Context(), operator, grant.Binding.ID, proof); audit.Outcome != InvalidDeviceProof {
		t.Fatalf("replayed renewal outcome = %v", audit)
	}
	if _, audit := renew(t, b, operator, next); audit.Outcome != Allowed {
		t.Fatalf("fresh renewal outcome = %v", audit)
	}
}
