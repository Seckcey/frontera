package managed

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

type regTestAuthority struct {
	now        func() time.Time
	role       Role
	enrollment Enrollment
}

func (a *regTestAuthority) CurrentAccess(_ context.Context, actor StaffID, dest Destination) (Snapshot, error) {
	now := a.now()
	return Snapshot{
		Staff: StaffState{
			ID:          actor,
			TenantID:    dest.TenantID,
			Role:        a.role,
			Identity:    StateActive,
			Membership:  StateActive,
			TenantScope: ScopeAllowed,
			ClientScope: ScopeAllowed,
			AgentScope:  ScopeAllowed,
		},
		Endpoint: EndpointState{
			Enrollment: a.enrollment,
			Tenant:     StateActive,
			Client:     StateActive,
			Device:     StateActive,
			Status:     StateActive,
		},
		CheckedAt:  now,
		ValidUntil: now.Add(time.Minute),
	}, nil
}

type regTestClock struct {
	mu   sync.Mutex
	wall time.Time
	mono time.Duration
}

func newRegTestClock(start time.Time) *regTestClock {
	return &regTestClock{wall: start.Round(0)}
}

func (c *regTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

func (c *regTestClock) Mono() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mono
}

func (c *regTestClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = c.wall.Add(d)
	c.mono += d
	return c.wall
}

func (c *regTestClock) Set(wall time.Time, mono time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wall = wall.Round(0)
	c.mono = mono
}

type regTestFixture struct {
	baseTime         time.Time
	clock            *regTestClock
	staffID          StaffID
	role             Role
	deviceKeyID      byte
	enrollment       Enrollment
	attempt          [milepostAttemptBytes]byte
	authorityKey     [ed25519.PublicKeySize]byte
	hostX25519       [staffTunnelHostKeyBytes]byte
	hostEd25519      [staffTunnelHostKeyBytes]byte
	viewerOrigin     string
	hostOrigin       string
	hostSocketTarget string
	broker           *Broker
	ticket           LaunchTicket
	grant            Grant
}

func newRegTestFixture(t *testing.T, role Role, deviceKeyID byte) regTestFixture {
	t.Helper()
	baseTime := time.Date(2026, time.December, 14, 19, 0, 0, 123_456_789, time.UTC)
	clock := newRegTestClock(baseTime)

	dest := Destination{TenantID: 101, ClientID: 202, AgentID: 303}
	enrollment := Enrollment{
		Destination:   dest,
		Generation:    7,
		DeviceKeyHash: testDeviceFingerprint(deviceKeyID),
	}
	auth := &regTestAuthority{now: clock.Now, role: role, enrollment: enrollment}
	broker := NewBroker(auth, clock.Now)

	const actor StaffID = 404
	ticket, audit := broker.Connect(t.Context(), actor, dest)
	if audit.Outcome != Allowed {
		t.Fatalf("Connect outcome = %v", audit)
	}
	launchProof := signDeviceProof(t, ticket.Challenge, deviceKeyID)
	grant, audit := broker.Redeem(t.Context(), actor, ticket.Token, launchProof)
	if audit.Outcome != Allowed {
		t.Fatalf("Redeem outcome = %v", audit)
	}

	var attempt [milepostAttemptBytes]byte
	for i := range attempt {
		attempt[i] = byte(0x21 + i)
	}
	return regTestFixture{
		baseTime:         baseTime,
		clock:            clock,
		staffID:          actor,
		role:             role,
		deviceKeyID:      deviceKeyID,
		enrollment:       enrollment,
		attempt:          attempt,
		authorityKey:     regDeterministicEd25519Pub(t, 0x11),
		hostX25519:       regDeterministicX25519Pub(t, 0x22),
		hostEd25519:      regDeterministicEd25519Pub(t, 0x33),
		viewerOrigin:     "https://app.frontera.io",
		hostOrigin:       staffTunnelHostOrigin,
		hostSocketTarget: "wss://tunnel.frontera.io",
		broker:           broker,
		ticket:           ticket,
		grant:            grant,
	}
}

func (f regTestFixture) mustScope(t *testing.T) staffTunnelScope {
	t.Helper()
	scope, err := newStaffTunnelScope(
		f.grant,
		f.role,
		f.attempt,
		f.ticket.Challenge,
		f.authorityKey,
		f.viewerOrigin,
		f.hostOrigin,
		f.hostSocketTarget,
	)
	if err != nil {
		t.Fatalf("newStaffTunnelScope error = %v", err)
	}
	return scope
}

func regDeterministicEd25519Pub(t *testing.T, tag byte) [ed25519.PublicKeySize]byte {
	t.Helper()
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = tag + byte(i)
	}
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	var out [ed25519.PublicKeySize]byte
	copy(out[:], pub)
	return out
}

func regDeterministicX25519Pub(t *testing.T, tag byte) [staffTunnelHostKeyBytes]byte {
	t.Helper()
	var seed [staffTunnelHostKeyBytes]byte
	for i := range seed {
		seed[i] = tag + byte(i*3+1)
	}
	priv, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	var out [staffTunnelHostKeyBytes]byte
	copy(out[:], priv.PublicKey().Bytes())
	return out
}

func signRegTranscriptProof(t *testing.T, transcript []byte, key byte) DeviceProof {
	t.Helper()
	privateKey := testDeviceKey(key)
	digest := sha256.Sum256(transcript)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return DeviceProof{PublicKey: testDevicePublicKey(privateKey), Signature: signature}
}

func signIndependentRegProof(
	t *testing.T,
	ch staffTunnelChallenge,
	hostX25519, hostEd25519 [staffTunnelHostKeyBytes]byte,
	deviceKey byte,
) DeviceProof {
	t.Helper()
	var raw []byte
	raw = append(raw, "frontera-staff-host-registration-v2\x00"...)
	binding := ch.bindingBytes()
	nonce := ch.nonceBytes()
	raw = append(raw, binding[:]...)
	raw = append(raw, nonce[:]...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(ch.registerByMillis()))
	raw = append(raw, hostX25519[:]...)
	raw = append(raw, hostEd25519[:]...)
	return signRegTranscriptProof(t, raw, deviceKey)
}

func TestStaffTunnelBindingAndSigningByteVectors(t *testing.T) {
	// Independent literal 288-byte scope preimage vectors:
	// "frontera-staff-scope-v2\0" (24B) + BE64(user,tenant,client,agent,gen) (40B) +
	// role=1|2 (1B) + keyHash (32B) + attempt (16B) + sessionID (16B) + launchNonce (32B) +
	// authorityPub (32B) + BE64(hardExpiryMs=0x00000193c0ffee42) (8B) +
	// BE16(23)||"https://app.frontera.io" +
	// BE16(29)||"https://frontera-host.invalid" +
	// BE16(29)||"wss://tunnel.frontera.io:8443".
	const adminScopePreimageHex = "" +
		"66726f6e746572612d73746166662d73636f70652d763200" +
		"0102030405060708" +
		"1112131415161718" +
		"2122232425262728" +
		"3132333435363738" +
		"4142434445464748" +
		"01" +
		"505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f" +
		"707172737475767778797a7b7c7d7e7f" +
		"808182838485868788898a8b8c8d8e8f" +
		"909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf" +
		"b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
		"00000193c0ffee42" +
		"001768747470733a2f2f6170702e66726f6e746572612e696f" +
		"001d68747470733a2f2f66726f6e746572612d686f73742e696e76616c6964" +
		"001d7773733a2f2f74756e6e656c2e66726f6e746572612e696f3a38343433"

	const techScopePreimageHex = "" +
		"66726f6e746572612d73746166662d73636f70652d763200" +
		"0102030405060708" +
		"1112131415161718" +
		"2122232425262728" +
		"3132333435363738" +
		"4142434445464748" +
		"02" +
		"505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f" +
		"707172737475767778797a7b7c7d7e7f" +
		"808182838485868788898a8b8c8d8e8f" +
		"909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf" +
		"b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
		"00000193c0ffee42" +
		"001768747470733a2f2f6170702e66726f6e746572612e696f" +
		"001d68747470733a2f2f66726f6e746572612d686f73742e696e76616c6964" +
		"001d7773733a2f2f74756e6e656c2e66726f6e746572612e696f3a38343433"

	wantAdminPreimage, err := hex.DecodeString(adminScopePreimageHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(wantAdminPreimage) != 288 {
		t.Fatalf("admin scope preimage len = %d, want 288", len(wantAdminPreimage))
	}
	wantTechPreimage, err := hex.DecodeString(techScopePreimageHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(wantTechPreimage) != 288 {
		t.Fatalf("tech scope preimage len = %d, want 288", len(wantTechPreimage))
	}

	var keyHash [sha256.Size]byte
	for i := range keyHash {
		keyHash[i] = byte(0x50 + i)
	}
	var attempt [milepostAttemptBytes]byte
	for i := range attempt {
		attempt[i] = byte(0x70 + i)
	}
	var rawSession [sessionIDBytes]byte
	for i := range rawSession {
		rawSession[i] = byte(0x80 + i)
	}
	var launchNonce [sha256.Size]byte
	for i := range launchNonce {
		launchNonce[i] = byte(0x90 + i)
	}
	var authorityKey [ed25519.PublicKeySize]byte
	for i := range authorityKey {
		authorityKey[i] = byte(0xb0 + i)
	}
	var renewalNonce [sha256.Size]byte
	for i := range renewalNonce {
		renewalNonce[i] = byte(0xd0 + i)
	}

	enrollment := Enrollment{
		Destination: Destination{
			TenantID: 0x1112131415161718,
			ClientID: 0x2122232425262728,
			AgentID:  0x3132333435363738,
		},
		Generation:    0x4142434445464748,
		DeviceKeyHash: keyHash,
	}
	const hardMs = int64(0x00000193c0ffee42)
	hardDeadline := time.UnixMilli(hardMs).Add(987_654 * time.Nanosecond)
	grant := Grant{
		Binding: SessionBinding{
			ID:           base64.RawURLEncoding.EncodeToString(rawSession[:]),
			StaffID:      0x0102030405060708,
			Enrollment:   enrollment,
			HardDeadline: hardDeadline,
		},
		ExpiresAt: hardDeadline.Add(-10 * time.Minute),
		RenewalChallenge: DeviceChallenge{
			Operation:  RenewDeviceProof,
			StaffID:    0x0102030405060708,
			Enrollment: enrollment,
			SessionID:  rawSession,
			Nonce:      renewalNonce,
		},
	}
	launch := DeviceChallenge{
		Operation:  LaunchDeviceProof,
		StaffID:    0x0102030405060708,
		Enrollment: enrollment,
		Nonce:      launchNonce,
	}

	adminScope, err := newStaffTunnelScope(
		grant,
		RoleAdmin,
		attempt,
		launch,
		authorityKey,
		"https://app.frontera.io",
		"https://frontera-host.invalid",
		"wss://tunnel.frontera.io:8443",
	)
	if err != nil {
		t.Fatalf("newStaffTunnelScope(admin) error = %v", err)
	}
	if adminScope.hardExpiryMillis() != hardMs {
		t.Fatalf("hardExpiryMillis = %x, want %x", adminScope.hardExpiryMillis(), hardMs)
	}
	wantAdminBinding := sha256.Sum256(wantAdminPreimage)
	if got := adminScope.bindingBytes(); got != wantAdminBinding {
		t.Fatalf("admin binding = %x, want %x", got, wantAdminBinding)
	}

	techScope, err := newStaffTunnelScope(
		grant,
		RoleTech,
		attempt,
		launch,
		authorityKey,
		"https://app.frontera.io",
		"https://frontera-host.invalid",
		"wss://tunnel.frontera.io:8443",
	)
	if err != nil {
		t.Fatalf("newStaffTunnelScope(tech) error = %v", err)
	}
	wantTechBinding := sha256.Sum256(wantTechPreimage)
	if wantTechBinding == wantAdminBinding {
		t.Fatal("admin and tech scope bindings collided")
	}
	if got := techScope.bindingBytes(); got != wantTechBinding {
		t.Fatalf("tech binding = %x, want %x", got, wantTechBinding)
	}

	// Independent literal 172-byte registration signing vector:
	// "frontera-staff-host-registration-v2\0" (36B) + binding (32B) + nonce (32B) +
	// BE64(registerByMs=0x00000193c0ff2ee0) (8B) + hostX25519 (32B) + hostEd25519 (32B).
	const signingHex = "" +
		"66726f6e746572612d73746166662d686f73742d726567697374726174696f6e2d763200" +
		"101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f" +
		"303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f" +
		"00000193c0ff2ee0" +
		"505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f" +
		"707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"

	wantSigning, err := hex.DecodeString(signingHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(wantSigning) != 172 {
		t.Fatalf("registration signing len = %d, want 172", len(wantSigning))
	}

	var vecBinding, vecNonce [sha256.Size]byte
	var vecX25519, vecEd25519 [staffTunnelHostKeyBytes]byte
	for i := range 32 {
		vecBinding[i] = byte(0x10 + i)
		vecNonce[i] = byte(0x30 + i)
		vecX25519[i] = byte(0x50 + i)
		vecEd25519[i] = byte(0x70 + i)
	}
	gotSigning := staffTunnelRegistrationSigningBytes(vecBinding, vecNonce, 0x00000193c0ff2ee0, vecX25519, vecEd25519)
	if !bytes.Equal(gotSigning, wantSigning) {
		t.Fatalf("registration signing bytes = %x, want %x", gotSigning, wantSigning)
	}
}

func TestStaffTunnelEndToEndFromRedeemedGrant(t *testing.T) {
	fix := newRegTestFixture(t, RoleAdmin, 1)
	scope := fix.mustScope(t)
	sameScope := fix.mustScope(t)
	if scope != sameScope {
		t.Fatal("identical staffTunnelScope values were not equal")
	}

	viewer, host, target := scope.origins()
	if scope.staff() != fix.staffID ||
		scope.deviceEnrollment() != fix.enrollment ||
		scope.rawSessionID() != fix.grant.RenewalChallenge.SessionID ||
		scope.staffRole() != RoleAdmin ||
		scope.attemptID() != fix.attempt ||
		scope.launchChallengeNonce() != fix.ticket.Challenge.Nonce ||
		scope.authorityPublicKey() != fix.authorityKey ||
		viewer != fix.viewerOrigin || host != fix.hostOrigin || target != fix.hostSocketTarget {
		t.Fatal("staffTunnelScope value accessors did not preserve redeemed grant binding")
	}

	onlineExpiry := fix.baseTime.Add(45 * time.Second)
	reg, err := newStaffTunnelRegistrationWithClocks(
		scope,
		onlineExpiry,
		fix.grant.ExpiresAt,
		fix.baseTime,
		fix.clock.Now,
		fix.clock.Mono,
	)
	if err != nil {
		t.Fatalf("newStaffTunnelRegistrationWithClocks error = %v", err)
	}

	// Mutating copies returned by value getters must never affect internal registration state.
	ch := reg.challenge()
	bCopy := reg.bindingBytes()
	nCopy := reg.nonceBytes()
	bCopy[0] ^= 0xff
	nCopy[0] ^= 0xff
	if reg.bindingBytes() != ch.bindingBytes() || reg.nonceBytes() != ch.nonceBytes() ||
		reg.registerByMillis() != ch.registerByMillis() || reg.tunnelScope() != scope {
		t.Fatal("challenge exposure did not preserve immutable values")
	}

	proof := signIndependentRegProof(t, ch, fix.hostX25519, fix.hostEd25519, fix.deviceKeyID)
	now := fix.clock.Advance(3 * time.Second)
	if err := reg.consume(now, scope, fix.hostX25519, fix.hostEd25519, proof); err != nil {
		t.Fatalf("consume valid proof error = %v", err)
	}
}

func TestStaffTunnelFieldAndKeyMutations(t *testing.T) {
	fix := newRegTestFixture(t, RoleAdmin, 1)
	baseScope := fix.mustScope(t)
	onlineExpiry := fix.baseTime.Add(45 * time.Second)
	reg, err := newStaffTunnelRegistrationWithClocks(
		baseScope,
		onlineExpiry,
		fix.grant.ExpiresAt,
		fix.baseTime,
		fix.clock.Now,
		fix.clock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	now := fix.clock.Advance(2 * time.Second)
	ch := reg.challenge()
	validProof := signIndependentRegProof(t, ch, fix.hostX25519, fix.hostEd25519, fix.deviceKeyID)

	buildMutatedScope := func(mutate func(*regTestFixture)) staffTunnelScope {
		m := fix
		mutate(&m)
		return m.mustScope(t)
	}

	altSession := fix.grant.RenewalChallenge.SessionID
	altSession[0] ^= 0x01
	altDeviceHash := testDeviceFingerprint(2)

	scopeMutations := []struct {
		name  string
		scope staffTunnelScope
	}{
		{"staff_id", buildMutatedScope(func(m *regTestFixture) {
			m.grant.Binding.StaffID++
			m.grant.RenewalChallenge.StaffID++
			m.ticket.Challenge.StaffID++
		})},
		{"tenant_id", buildMutatedScope(func(m *regTestFixture) {
			m.grant.Binding.TenantID++
			m.grant.RenewalChallenge.Enrollment.TenantID++
			m.ticket.Challenge.Enrollment.TenantID++
		})},
		{"client_id", buildMutatedScope(func(m *regTestFixture) {
			m.grant.Binding.ClientID++
			m.grant.RenewalChallenge.Enrollment.ClientID++
			m.ticket.Challenge.Enrollment.ClientID++
		})},
		{"agent_id", buildMutatedScope(func(m *regTestFixture) {
			m.grant.Binding.AgentID++
			m.grant.RenewalChallenge.Enrollment.AgentID++
			m.ticket.Challenge.Enrollment.AgentID++
		})},
		{"generation", buildMutatedScope(func(m *regTestFixture) {
			m.grant.Binding.Generation++
			m.grant.RenewalChallenge.Enrollment.Generation++
			m.ticket.Challenge.Enrollment.Generation++
		})},
		{"alternate_device_hash", buildMutatedScope(func(m *regTestFixture) {
			m.grant.Binding.DeviceKeyHash = altDeviceHash
			m.grant.RenewalChallenge.Enrollment.DeviceKeyHash = altDeviceHash
			m.ticket.Challenge.Enrollment.DeviceKeyHash = altDeviceHash
		})},
		{"swapped_role_admin_to_tech", buildMutatedScope(func(m *regTestFixture) {
			m.role = RoleTech
		})},
		{"attempt", buildMutatedScope(func(m *regTestFixture) {
			m.attempt[15] ^= 0x01
		})},
		{"session_id", buildMutatedScope(func(m *regTestFixture) {
			m.grant.Binding.ID = base64.RawURLEncoding.EncodeToString(altSession[:])
			m.grant.RenewalChallenge.SessionID = altSession
		})},
		{"launch_nonce", buildMutatedScope(func(m *regTestFixture) {
			m.ticket.Challenge.Nonce[0] ^= 0x01
		})},
		{"authority_key", buildMutatedScope(func(m *regTestFixture) {
			m.authorityKey = regDeterministicEd25519Pub(t, 0x99)
		})},
		{"hard_deadline_ms", buildMutatedScope(func(m *regTestFixture) {
			m.grant.Binding.HardDeadline = m.grant.Binding.HardDeadline.Add(time.Millisecond)
		})},
		{"viewer_origin", buildMutatedScope(func(m *regTestFixture) {
			m.viewerOrigin = "https://console.frontera.io:8443"
		})},
		{"host_socket_target", buildMutatedScope(func(m *regTestFixture) {
			m.hostSocketTarget = "wss://relay2.frontera.io:8443"
		})},
	}

	// Host origin is fixed to staffTunnelHostOrigin; mutating it fails scope construction and invalidates raw copies.
	if _, err := newStaffTunnelScope(
		fix.grant, fix.role, fix.attempt, fix.ticket.Challenge, fix.authorityKey,
		fix.viewerOrigin, "https://127.0.0.1:19443", fix.hostSocketTarget,
	); !errors.Is(err, errInvalidStaffTunnelOrigin) {
		t.Fatalf("non-sentinel hostOrigin err = %v, want invalid origin", err)
	}
	badHostScope := baseScope
	badHostScope.hostOrigin = "https://127.0.0.1:19443"
	if badHostScope.valid() || badHostScope.bindingBytes() != ([sha256.Size]byte{}) {
		t.Fatal("mutated non-sentinel hostOrigin appeared valid")
	}
	if err := reg.consume(now, badHostScope, fix.hostX25519, fix.hostEd25519, validProof); !errors.Is(err, errStaffTunnelScopeMismatch) {
		t.Fatalf("mutated hostOrigin expectedScope err = %v, want scope mismatch", err)
	}

	for _, tc := range scopeMutations {
		if tc.scope == baseScope {
			t.Fatalf("%s mutation produced equal scope", tc.name)
		}
		if tc.scope.bindingBytes() == baseScope.bindingBytes() {
			t.Fatalf("%s mutation produced identical scope binding", tc.name)
		}
		if err := reg.consume(now, tc.scope, fix.hostX25519, fix.hostEd25519, validProof); !errors.Is(err, errStaffTunnelScopeMismatch) {
			t.Fatalf("%s expected scope mismatch, got %v", tc.name, err)
		}
		mutatedChallenge := staffTunnelChallenge{
			binding:      tc.scope.bindingBytes(),
			nonce:        ch.nonceBytes(),
			registerByMs: ch.registerByMillis(),
		}
		wrongBindingProof := signIndependentRegProof(t, mutatedChallenge, fix.hostX25519, fix.hostEd25519, fix.deviceKeyID)
		if err := reg.consume(now, baseScope, fix.hostX25519, fix.hostEd25519, wrongBindingProof); !errors.Is(err, errInvalidStaffTunnelProof) {
			t.Fatalf("%s mutated binding proof = %v, want invalid proof", tc.name, err)
		}
	}

	// Also verify swapped tech -> admin direction.
	techFix := newRegTestFixture(t, RoleTech, 1)
	techScope := techFix.mustScope(t)
	techReg, err := newStaffTunnelRegistrationWithClocks(
		techScope,
		onlineExpiry,
		techFix.grant.ExpiresAt,
		techFix.baseTime,
		techFix.clock.Now,
		techFix.clock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	techNow := techFix.clock.Advance(2 * time.Second)
	techProof := signIndependentRegProof(t, techReg.challenge(), techFix.hostX25519, techFix.hostEd25519, 1)
	if err := techReg.consume(techNow, baseScope, techFix.hostX25519, techFix.hostEd25519, techProof); !errors.Is(err, errStaffTunnelScopeMismatch) {
		t.Fatalf("tech->admin role swap err = %v, want scope mismatch", err)
	}

	// Signing-field, host-key, nonce, deadline, and alternate-device proof mutations.
	wrongNonce := ch
	wrongNonce.nonce[0] ^= 0x01
	wrongDeadline := ch
	wrongDeadline.registerByMs++
	altX25519 := regDeterministicX25519Pub(t, 0x44)
	altEd25519 := regDeterministicEd25519Pub(t, 0x55)

	otherClock := newRegTestClock(fix.baseTime)
	otherReg, err := newStaffTunnelRegistrationWithClocks(
		baseScope,
		onlineExpiry,
		fix.grant.ExpiresAt,
		fix.baseTime,
		otherClock.Now,
		otherClock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	if otherReg.nonceBytes() == reg.nonceBytes() {
		t.Fatal("distinct registration challenges shared the same random nonce")
	}

	altDeviceProof := signIndependentRegProof(t, ch, fix.hostX25519, fix.hostEd25519, 2)
	hybridAltSigProof := DeviceProof{
		PublicKey: validProof.PublicKey,
		Signature: altDeviceProof.Signature,
	}

	badProofCases := []struct {
		name   string
		x25519 [staffTunnelHostKeyBytes]byte
		ed     [staffTunnelHostKeyBytes]byte
		proof  DeviceProof
	}{
		{"mutated_nonce", fix.hostX25519, fix.hostEd25519, signIndependentRegProof(t, wrongNonce, fix.hostX25519, fix.hostEd25519, 1)},
		{"mutated_register_by", fix.hostX25519, fix.hostEd25519, signIndependentRegProof(t, wrongDeadline, fix.hostX25519, fix.hostEd25519, 1)},
		{"mutated_host_x25519", altX25519, fix.hostEd25519, validProof},
		{"mutated_host_ed25519", fix.hostX25519, altEd25519, validProof},
		{"swapped_host_x25519_and_ed25519", fix.hostEd25519, fix.hostX25519, validProof},
		{"alternate_device_key", fix.hostX25519, fix.hostEd25519, altDeviceProof},
		{"enrolled_pubkey_with_alternate_device_sig", fix.hostX25519, fix.hostEd25519, hybridAltSigProof},
		{"proof_from_other_challenge_nonce", fix.hostX25519, fix.hostEd25519, signIndependentRegProof(t, otherReg.challenge(), fix.hostX25519, fix.hostEd25519, 1)},
	}
	for _, tc := range badProofCases {
		if err := reg.consume(now, baseScope, tc.x25519, tc.ed, tc.proof); !errors.Is(err, errInvalidStaffTunnelProof) {
			t.Fatalf("%s error = %v, want invalid proof", tc.name, err)
		}
	}

	// None of the rejected mutations or invalid proofs may consume the challenge.
	if err := reg.consume(now, baseScope, fix.hostX25519, fix.hostEd25519, validProof); err != nil {
		t.Fatalf("valid consume after rejected mutations failed = %v", err)
	}
}

func TestStaffTunnelReplayRaceAndInvalidation(t *testing.T) {
	fix := newRegTestFixture(t, RoleAdmin, 1)
	scope := fix.mustScope(t)
	onlineExpiry := fix.baseTime.Add(45 * time.Second)
	reg, err := newStaffTunnelRegistrationWithClocks(
		scope,
		onlineExpiry,
		fix.grant.ExpiresAt,
		fix.baseTime,
		fix.clock.Now,
		fix.clock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	now := fix.clock.Advance(time.Second)
	proof := signIndependentRegProof(t, reg.challenge(), fix.hostX25519, fix.hostEd25519, fix.deviceKeyID)

	const workers = 32
	results := make(chan error, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			<-start
			results <- reg.consume(now, scope, fix.hostX25519, fix.hostEd25519, proof)
		})
	}
	close(start)
	wg.Wait()
	close(results)

	var accepted, replayed int
	for err := range results {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, errStaffTunnelRegistrationConsumed):
			replayed++
		default:
			t.Fatalf("unexpected concurrent consume err = %v", err)
		}
	}
	if accepted != 1 || replayed != workers-1 {
		t.Fatalf("concurrent consume accepted = %d, replayed = %d", accepted, replayed)
	}
	if err := reg.consume(now, scope, fix.hostX25519, fix.hostEd25519, proof); !errors.Is(err, errStaffTunnelRegistrationConsumed) {
		t.Fatalf("sequential replay err = %v, want consumed", err)
	}

	// Explicit invalidation for Stop/supersession is latched and safe on nil.
	var nilReg *staffTunnelRegistration
	nilReg.invalidate()

	stoppedClock := newRegTestClock(fix.baseTime)
	stopped, err := newStaffTunnelRegistrationWithClocks(
		scope,
		onlineExpiry,
		fix.grant.ExpiresAt,
		fix.baseTime,
		stoppedClock.Now,
		stoppedClock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	stoppedNow := stoppedClock.Advance(time.Second)
	stoppedProof := signIndependentRegProof(t, stopped.challenge(), fix.hostX25519, fix.hostEd25519, fix.deviceKeyID)
	stopped.invalidate()
	stopped.invalidate()
	if err := stopped.consume(stoppedNow, scope, fix.hostX25519, fix.hostEd25519, stoppedProof); !errors.Is(err, errStaffTunnelRegistrationInvalid) {
		t.Fatalf("consume after invalidate err = %v, want invalidated", err)
	}

	// Racing invalidate against concurrent consume calls.
	racedClock := newRegTestClock(fix.baseTime)
	raced, err := newStaffTunnelRegistrationWithClocks(
		scope,
		onlineExpiry,
		fix.grant.ExpiresAt,
		fix.baseTime,
		racedClock.Now,
		racedClock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	racedNow := racedClock.Advance(time.Second)
	racedProof := signIndependentRegProof(t, raced.challenge(), fix.hostX25519, fix.hostEd25519, racedProofKey(fix))
	raceResults := make(chan error, 16)
	raceStart := make(chan struct{})
	var raceWG sync.WaitGroup
	raceWG.Go(func() {
		<-raceStart
		raced.invalidate()
	})
	for range 16 {
		raceWG.Go(func() {
			<-raceStart
			raceResults <- raced.consume(racedNow, scope, fix.hostX25519, fix.hostEd25519, racedProof)
		})
	}
	close(raceStart)
	raceWG.Wait()
	close(raceResults)

	var raceAccepted int
	for err := range raceResults {
		switch {
		case err == nil:
			raceAccepted++
		case errors.Is(err, errStaffTunnelRegistrationInvalid), errors.Is(err, errStaffTunnelRegistrationConsumed):
		default:
			t.Fatalf("unexpected invalidate race err = %v", err)
		}
	}
	if raceAccepted > 1 {
		t.Fatalf("invalidate race accepted %d consumes", raceAccepted)
	}
	if err := raced.consume(racedNow, scope, fix.hostX25519, fix.hostEd25519, racedProof); !errors.Is(err, errStaffTunnelRegistrationInvalid) {
		t.Fatalf("post-invalidate consume err = %v, want invalidated", err)
	}
}

func racedProofKey(fix regTestFixture) byte { return fix.deviceKeyID }

func TestStaffTunnelDeadlinesStaleEqualAndWallRollback(t *testing.T) {
	fix := newRegTestFixture(t, RoleAdmin, 1)
	issued := fix.baseTime.UTC().Truncate(time.Second).Add(time.Second + 500_900_000*time.Nanosecond)
	issuedMs := issued.UnixMilli()
	grantExpiry := fix.grant.ExpiresAt
	if !issued.After(fix.baseTime) || !issued.Add(staffTunnelRegistrationLifetime).Before(grantExpiry) {
		t.Fatalf("issued %v and 12s registration window must lie within grant [%v, %v)", issued, fix.baseTime, grantExpiry)
	}

	openAt := func(s staffTunnelScope, online, grant, issueAt time.Time) (*staffTunnelRegistration, *regTestClock, error) {
		c := newRegTestClock(issueAt)
		r, err := newStaffTunnelRegistrationWithClocks(s, online, grant, issueAt, c.Now, c.Mono)
		return r, c, err
	}

	// Verify floor(min(issued+12s, online, grant, hard)) when each bound is tightest.
	scopeLong := fix.mustScope(t)
	reg12s, _, err := openAt(scopeLong, issued.Add(45*time.Second), grantExpiry, issued)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := reg12s.registerByMillis(), issuedMs+12_000; got != want {
		t.Fatalf("12s cap registerByMillis = %d, want %d", got, want)
	}

	onlineCap := time.UnixMilli(issuedMs + 7_321).Add(999_999 * time.Nanosecond)
	regOnline, _, err := openAt(scopeLong, onlineCap, grantExpiry, issued)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := regOnline.registerByMillis(), issuedMs+7_321; got != want {
		t.Fatalf("online cap registerByMillis = %d, want %d", got, want)
	}

	grantCap := time.UnixMilli(issuedMs + 4_567).Add(888_888 * time.Nanosecond)
	regGrant, _, err := openAt(scopeLong, issued.Add(45*time.Second), grantCap, issued)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := regGrant.registerByMillis(), issuedMs+4_567; got != want {
		t.Fatalf("grant cap registerByMillis = %d, want %d", got, want)
	}

	hardFix := fix
	hardCap := time.UnixMilli(issuedMs + 3_210).Add(777_777 * time.Nanosecond)
	hardFix.grant.Binding.HardDeadline = hardCap
	hardFix.grant.ExpiresAt = hardCap
	scopeHard := hardFix.mustScope(t)
	regHard, _, err := openAt(scopeHard, issued.Add(45*time.Second), issued.Add(30*time.Second), issued)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := regHard.registerByMillis(), issuedMs+3_210; got != want {
		t.Fatalf("hard cap registerByMillis = %d, want %d", got, want)
	}

	// Stale or equal deadlines at issuance (either caller issuedAt or live trusted clock) must fail closed.
	staleCases := []struct {
		name    string
		scope   staffTunnelScope
		online  time.Time
		grant   time.Time
		issueAt time.Time
		liveNow time.Time
	}{
		{"online_before_issued", scopeLong, issued.Add(-time.Millisecond), grantExpiry, issued, issued},
		{"online_equal_issued", scopeLong, issued, grantExpiry, issued, issued},
		{"online_floors_below_issued", scopeLong, issued.Add(50 * time.Microsecond), grantExpiry, issued, issued},
		{"grant_equal_issued", scopeLong, issued.Add(30 * time.Second), issued, issued, issued},
		{"hard_before_issued", scopeHard, issued.Add(30 * time.Second), issued.Add(30 * time.Second), hardCap, hardCap},
		{"live_wall_at_register_by", scopeLong, issued.Add(45 * time.Second), grantExpiry, issued, time.UnixMilli(issuedMs + 12_000)},
		{"live_wall_after_register_by", scopeLong, issued.Add(45 * time.Second), grantExpiry, issued, time.UnixMilli(issuedMs + 12_001)},
		{"live_wall_at_grant_expiry", scopeLong, issued.Add(45 * time.Second), grantCap, issued, grantCap},
		{"live_wall_at_online_expiry", scopeLong, onlineCap, grantExpiry, issued, onlineCap},
	}
	for _, tc := range staleCases {
		c := newRegTestClock(tc.liveNow)
		if _, err := newStaffTunnelRegistrationWithClocks(tc.scope, tc.online, tc.grant, tc.issueAt, c.Now, c.Mono); !errors.Is(err, errStaffTunnelRegistrationExpired) {
			t.Fatalf("%s error = %v, want expired", tc.name, err)
		}
	}

	// Exact boundary: 1ns before floored deadline succeeds; equal and stale fail and latch expiry.
	justBefore, jbClock, err := openAt(scopeLong, issued.Add(45*time.Second), grantExpiry, issued)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.UnixMilli(justBefore.registerByMillis())
	jbAt := deadline.Add(-time.Nanosecond)
	jbClock.Set(jbAt, jbAt.Sub(issued))
	jbProof := signIndependentRegProof(t, justBefore.challenge(), fix.hostX25519, fix.hostEd25519, 1)
	if err := justBefore.consume(jbAt, scopeLong, fix.hostX25519, fix.hostEd25519, jbProof); err != nil {
		t.Fatalf("1ns before deadline failed = %v", err)
	}

	atEqual, eqClock, err := openAt(scopeLong, issued.Add(45*time.Second), grantExpiry, issued)
	if err != nil {
		t.Fatal(err)
	}
	eqClock.Set(deadline, deadline.Sub(issued))
	eqProof := signIndependentRegProof(t, atEqual.challenge(), fix.hostX25519, fix.hostEd25519, 1)
	if err := atEqual.consume(deadline, scopeLong, fix.hostX25519, fix.hostEd25519, eqProof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("consume at exact deadline err = %v, want expired", err)
	}
	eqClock.Set(issued.Add(time.Second), deadline.Sub(issued))
	if err := atEqual.consume(issued.Add(time.Second), scopeLong, fix.hostX25519, fix.hostEd25519, eqProof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("latched expiry cleared on wall rollback: err = %v", err)
	}

	atStale, staleClock, err := openAt(scopeLong, issued.Add(45*time.Second), grantExpiry, issued)
	if err != nil {
		t.Fatal(err)
	}
	staleAt := deadline.Add(time.Millisecond)
	staleClock.Set(staleAt, staleAt.Sub(issued))
	staleProof := signIndependentRegProof(t, atStale.challenge(), fix.hostX25519, fix.hostEd25519, 1)
	if err := atStale.consume(staleAt, scopeLong, fix.hostX25519, fix.hostEd25519, staleProof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("consume after deadline err = %v, want expired", err)
	}

	// Wall clock rollback with monotonic elapsed must never extend the 12s or grant deadline.
	issuedExact := time.UnixMilli(issuedMs)
	rolledValidClock := newRegTestClock(issuedExact)
	rolledValid, err := newStaffTunnelRegistrationWithClocks(
		scopeLong,
		issuedExact.Add(45*time.Second),
		grantExpiry,
		issuedExact,
		rolledValidClock.Now,
		rolledValidClock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	rolledValidClock.Set(issuedExact.Add(-25*time.Second), 5*time.Second)
	rolledValidProof := signIndependentRegProof(t, rolledValid.challenge(), fix.hostX25519, fix.hostEd25519, 1)
	if err := rolledValid.consume(issuedExact.Add(-25*time.Second), scopeLong, fix.hostX25519, fix.hostEd25519, rolledValidProof); err != nil {
		t.Fatalf("consume at 5s monotonic despite wall rollback failed = %v", err)
	}

	rolledExpClock := newRegTestClock(issuedExact)
	rolledExpired, err := newStaffTunnelRegistrationWithClocks(
		scopeLong,
		issuedExact.Add(45*time.Second),
		grantExpiry,
		issuedExact,
		rolledExpClock.Now,
		rolledExpClock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	rolledExpProof := signIndependentRegProof(t, rolledExpired.challenge(), fix.hostX25519, fix.hostEd25519, 1)
	rolledExpClock.Set(issuedExact.Add(-18*time.Second), 12*time.Second)
	// Wall rolled back by -30s (so wall reads issuedExact - 18s, well below registerBy),
	// but 12s of monotonic time elapsed: must expire and latch.
	if err := rolledExpired.consume(issuedExact.Add(-18*time.Second), scopeLong, fix.hostX25519, fix.hostEd25519, rolledExpProof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("wall rollback extended 12s deadline: err = %v", err)
	}
	rolledExpClock.Set(issuedExact.Add(time.Second), time.Second)
	if err := rolledExpired.consume(issuedExact.Add(time.Second), scopeLong, fix.hostX25519, fix.hostEd25519, rolledExpProof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("monotonic expiry was not latched: err = %v", err)
	}

	// Shorter grant deadline (4s) also must not extend on wall rollback.
	shortClock := newRegTestClock(issuedExact)
	shortGrantReg, err := newStaffTunnelRegistrationWithClocks(
		scopeLong,
		issuedExact.Add(45*time.Second),
		issuedExact.Add(4*time.Second),
		issuedExact,
		shortClock.Now,
		shortClock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	shortProof := signIndependentRegProof(t, shortGrantReg.challenge(), fix.hostX25519, fix.hostEd25519, 1)
	shortClock.Set(issuedExact.Add(-20*time.Second), 4*time.Second)
	if err := shortGrantReg.consume(issuedExact.Add(-20*time.Second), scopeLong, fix.hostX25519, fix.hostEd25519, shortProof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("wall rollback extended 4s grant deadline: err = %v", err)
	}

	// Forward wall jump past deadline also expires and latches even when monotonic elapsed is 1s and callerNow is stale.
	wallJumpClock := newRegTestClock(issuedExact)
	wallJumpReg, err := newStaffTunnelRegistrationWithClocks(
		scopeLong,
		issuedExact.Add(45*time.Second),
		grantExpiry,
		issuedExact,
		wallJumpClock.Now,
		wallJumpClock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	wallJumpProof := signIndependentRegProof(t, wallJumpReg.challenge(), fix.hostX25519, fix.hostEd25519, 1)
	wallJumpClock.Set(issuedExact.Add(12*time.Second), time.Second)
	if err := wallJumpReg.consume(issuedExact.Add(2*time.Second), scopeLong, fix.hostX25519, fix.hostEd25519, wallJumpProof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("forward wall jump past deadline err = %v, want expired", err)
	}
	wallJumpClock.Set(issuedExact.Add(2*time.Second), time.Second)
	if err := wallJumpReg.consume(issuedExact.Add(2*time.Second), scopeLong, fix.hostX25519, fix.hostEd25519, wallJumpProof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("forward wall jump expiry was not latched: err = %v", err)
	}
}

type regStepClock struct {
	mu        sync.Mutex
	walls     []time.Time
	monos     []time.Duration
	wallCalls int
	monoCalls int
}

func (c *regStepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	idx := min(c.wallCalls, len(c.walls)-1)
	c.wallCalls++
	return c.walls[idx]
}

func (c *regStepClock) Mono() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	idx := min(c.monoCalls, len(c.monos)-1)
	c.monoCalls++
	return c.monos[idx]
}

func (c *regStepClock) Counts() (walls, monos int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wallCalls, c.monoCalls
}

func TestStaffTunnelVerificationCrossingAndClockIntegrity(t *testing.T) {
	fix := newRegTestFixture(t, RoleAdmin, 1)
	scope := fix.mustScope(t)
	issuedExact := fix.baseTime.UTC().Truncate(time.Second).Add(2 * time.Second)
	registerBy := issuedExact.Add(staffTunnelRegistrationLifetime)
	frozenCallerNow := issuedExact.Add(2 * time.Second)

	// Nil clock rejection and negative monotonic anchor rejection.
	if _, err := newStaffTunnelRegistrationWithClocks(scope, issuedExact.Add(45*time.Second), fix.grant.ExpiresAt, issuedExact, nil, fix.clock.Mono); !errors.Is(err, errInvalidStaffTunnelChallenge) {
		t.Fatalf("nil wall clock err = %v, want invalid challenge", err)
	}
	if _, err := newStaffTunnelRegistrationWithClocks(scope, issuedExact.Add(45*time.Second), fix.grant.ExpiresAt, issuedExact, fix.clock.Now, nil); !errors.Is(err, errInvalidStaffTunnelChallenge) {
		t.Fatalf("nil monotonic clock err = %v, want invalid challenge", err)
	}
	if _, err := newStaffTunnelRegistrationWithClocks(
		scope,
		issuedExact.Add(45*time.Second),
		fix.grant.ExpiresAt,
		issuedExact,
		func() time.Time { return issuedExact },
		func() time.Duration { return -time.Nanosecond },
	); !errors.Is(err, errStaffTunnelRegistrationExpired) {
		t.Fatalf("negative monotonic start err = %v, want expired", err)
	}

	cases := []struct {
		name      string
		walls     []time.Time
		monos     []time.Duration
		wantCalls int
	}{
		{
			name: "pre_validation_wall_equality_with_frozen_caller",
			walls: []time.Time{
				issuedExact,
				registerBy,
				issuedExact.Add(time.Second),
			},
			monos: []time.Duration{
				0,
				2 * time.Second,
				2 * time.Second,
			},
			wantCalls: 2,
		},
		{
			name: "pre_validation_mono_equality_under_wall_rollback_with_frozen_caller",
			walls: []time.Time{
				issuedExact,
				issuedExact.Add(-10 * time.Second),
				issuedExact.Add(time.Second),
			},
			monos: []time.Duration{
				0,
				12 * time.Second,
				12 * time.Second,
			},
			wantCalls: 2,
		},
		{
			name: "mid_verification_cross_to_equality_after_validation",
			walls: []time.Time{
				issuedExact,
				registerBy.Add(-time.Nanosecond),
				registerBy,
				issuedExact.Add(time.Second),
			},
			monos: []time.Duration{
				0,
				12*time.Second - time.Nanosecond,
				12 * time.Second,
				12 * time.Second,
			},
			wantCalls: 3,
		},
		{
			name: "mid_verification_wall_cross_after_register_by",
			walls: []time.Time{
				issuedExact,
				registerBy.Add(-time.Millisecond),
				registerBy.Add(5 * time.Millisecond),
				issuedExact.Add(time.Second),
			},
			monos: []time.Duration{
				0,
				2 * time.Second,
				3 * time.Second,
				3 * time.Second,
			},
			wantCalls: 3,
		},
		{
			name: "mid_verification_mono_cross_after_register_by_under_wall_rollback",
			walls: []time.Time{
				issuedExact,
				issuedExact.Add(-15 * time.Second),
				issuedExact.Add(-15 * time.Second),
				issuedExact.Add(time.Second),
			},
			monos: []time.Duration{
				0,
				12*time.Second - time.Millisecond,
				12*time.Second + 5*time.Millisecond,
				12*time.Second + 5*time.Millisecond,
			},
			wantCalls: 3,
		},
		{
			name: "pre_validation_monotonic_regression_below_anchor",
			walls: []time.Time{
				issuedExact,
				issuedExact.Add(time.Second),
				issuedExact.Add(2 * time.Second),
			},
			monos: []time.Duration{
				10 * time.Second,
				10*time.Second - time.Nanosecond,
				11 * time.Second,
			},
			wantCalls: 2,
		},
		{
			name: "mid_verification_monotonic_regression_after_validation",
			walls: []time.Time{
				issuedExact,
				issuedExact.Add(2 * time.Second),
				issuedExact.Add(2 * time.Second),
				issuedExact.Add(3 * time.Second),
			},
			monos: []time.Duration{
				10 * time.Second,
				12 * time.Second,
				11 * time.Second,
				13 * time.Second,
			},
			wantCalls: 3,
		},
	}

	for _, tc := range cases {
		clock := &regStepClock{walls: tc.walls, monos: tc.monos}
		reg, err := newStaffTunnelRegistrationWithClocks(
			scope,
			issuedExact.Add(45*time.Second),
			fix.grant.ExpiresAt,
			issuedExact,
			clock.Now,
			clock.Mono,
		)
		if err != nil {
			t.Fatalf("%s open error = %v", tc.name, err)
		}
		if got, want := reg.registerByMillis(), registerBy.UnixMilli(); got != want {
			t.Fatalf("%s registerByMillis = %d, want %d", tc.name, got, want)
		}
		proof := signIndependentRegProof(t, reg.challenge(), fix.hostX25519, fix.hostEd25519, fix.deviceKeyID)
		if err := reg.consume(frozenCallerNow, scope, fix.hostX25519, fix.hostEd25519, proof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
			t.Fatalf("%s consume err = %v, want expired", tc.name, err)
		}
		gotWallCalls, gotMonoCalls := clock.Counts()
		if gotWallCalls != tc.wantCalls || gotMonoCalls != tc.wantCalls {
			t.Fatalf("%s clock samples = (%d, %d), want (%d, %d)", tc.name, gotWallCalls, gotMonoCalls, tc.wantCalls, tc.wantCalls)
		}
		// Refusal must permanently latch even if a subsequent caller/clock reports an early valid time.
		if err := reg.consume(issuedExact.Add(time.Second), scope, fix.hostX25519, fix.hostEd25519, proof); !errors.Is(err, errStaffTunnelRegistrationExpired) {
			t.Fatalf("%s retry after refusal err = %v, want permanent expired refusal", tc.name, err)
		}
	}
}

func TestStaffTunnelV1CrossPurposeRejection(t *testing.T) {
	fix := newRegTestFixture(t, RoleAdmin, 1)
	scope := fix.mustScope(t)
	reg, err := newStaffTunnelRegistrationWithClocks(
		scope,
		fix.baseTime.Add(45*time.Second),
		fix.grant.ExpiresAt,
		fix.baseTime,
		fix.clock.Now,
		fix.clock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	now := fix.clock.Advance(time.Second)

	// v1 launch and v1 renewal proofs signed by the same enrolled device key must not satisfy v2 registration.
	v1LaunchProof := signDeviceProof(t, fix.ticket.Challenge, fix.deviceKeyID)
	if err := reg.consume(now, scope, fix.hostX25519, fix.hostEd25519, v1LaunchProof); !errors.Is(err, errInvalidStaffTunnelProof) {
		t.Fatalf("v1 launch proof accepted as v2 registration: %v", err)
	}
	v1RenewProof := signDeviceProof(t, fix.grant.RenewalChallenge, fix.deviceKeyID)
	if err := reg.consume(now, scope, fix.hostX25519, fix.hostEd25519, v1RenewProof); !errors.Is(err, errInvalidStaffTunnelProof) {
		t.Fatalf("v1 renewal proof accepted as v2 registration: %v", err)
	}

	// Conversely, a valid v2 registration proof must not satisfy v1 Broker.Redeem or Broker.Renew.
	v2Proof := signIndependentRegProof(t, reg.challenge(), fix.hostX25519, fix.hostEd25519, fix.deviceKeyID)
	nextTicket, audit := fix.broker.Connect(t.Context(), fix.staffID, fix.enrollment.Destination)
	if audit.Outcome != Allowed {
		t.Fatalf("Connect outcome = %v", audit)
	}
	if _, audit := fix.broker.Redeem(t.Context(), fix.staffID, nextTicket.Token, v2Proof); audit.Outcome != InvalidDeviceProof {
		t.Fatalf("v2 proof accepted by v1 Redeem: %v", audit)
	}
	if _, audit := fix.broker.Renew(t.Context(), fix.staffID, fix.grant.Binding.ID, v2Proof); audit.Outcome != InvalidDeviceProof {
		t.Fatalf("v2 proof accepted by v1 Renew: %v", audit)
	}

	// v2 challenge remains unconsumed and accepts its genuine v2 proof.
	if err := reg.consume(now, scope, fix.hostX25519, fix.hostEd25519, v2Proof); err != nil {
		t.Fatalf("valid v2 proof failed after cross-purpose attempts: %v", err)
	}
}

func TestStaffTunnelMalformedAndZeroInputs(t *testing.T) {
	fix := newRegTestFixture(t, RoleAdmin, 1)

	// Valid canonical HTTPS viewer, fixed host sentinel, and distinct canonical WSS authority targets.
	validTriples := [][3]string{
		{"https://127.0.0.1:18443", staffTunnelHostOrigin, "wss://127.0.0.1:19443"},
		{"https://[::1]:18443", staffTunnelHostOrigin, "wss://[::1]:19443"},
		{"https://localhost:3000", staffTunnelHostOrigin, "wss://localhost:3002"},
		{"https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"https://app.frontera.io:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io:9443"},
	}
	for _, triple := range validTriples {
		if _, err := newStaffTunnelScope(
			fix.grant, fix.role, fix.attempt, fix.ticket.Challenge, fix.authorityKey,
			triple[0], triple[1], triple[2],
		); err != nil {
			t.Fatalf("rejected valid origin triple %v: %v", triple, err)
		}
	}

	// Non-canonical base64url session ID with non-zero trailing padding bit.
	rawZeroLast := [sessionIDBytes]byte{0: 1}
	canonicalZeroLast := base64.RawURLEncoding.EncodeToString(rawZeroLast[:])
	nonCanonicalSessionID := canonicalZeroLast[:21] + "B"
	var zeroSession [sessionIDBytes]byte

	invalidScopes := []struct {
		name   string
		mutate func(*regTestFixture)
	}{
		{"empty_role", func(m *regTestFixture) { m.role = "" }},
		{"unknown_role", func(m *regTestFixture) { m.role = "owner" }},
		{"uppercase_role", func(m *regTestFixture) { m.role = "ADMIN" }},
		{"zero_staff_id", func(m *regTestFixture) {
			m.grant.Binding.StaffID = 0
			m.grant.RenewalChallenge.StaffID = 0
			m.ticket.Challenge.StaffID = 0
		}},
		{"negative_staff_id", func(m *regTestFixture) {
			m.grant.Binding.StaffID = -1
			m.grant.RenewalChallenge.StaffID = -1
			m.ticket.Challenge.StaffID = -1
		}},
		{"zero_tenant", func(m *regTestFixture) {
			m.grant.Binding.TenantID = 0
			m.grant.RenewalChallenge.Enrollment.TenantID = 0
			m.ticket.Challenge.Enrollment.TenantID = 0
		}},
		{"zero_client", func(m *regTestFixture) {
			m.grant.Binding.ClientID = 0
			m.grant.RenewalChallenge.Enrollment.ClientID = 0
			m.ticket.Challenge.Enrollment.ClientID = 0
		}},
		{"zero_agent", func(m *regTestFixture) {
			m.grant.Binding.AgentID = 0
			m.grant.RenewalChallenge.Enrollment.AgentID = 0
			m.ticket.Challenge.Enrollment.AgentID = 0
		}},
		{"zero_generation", func(m *regTestFixture) {
			m.grant.Binding.Generation = 0
			m.grant.RenewalChallenge.Enrollment.Generation = 0
			m.ticket.Challenge.Enrollment.Generation = 0
		}},
		{"zero_device_key_hash", func(m *regTestFixture) {
			m.grant.Binding.DeviceKeyHash = [sha256.Size]byte{}
			m.grant.RenewalChallenge.Enrollment.DeviceKeyHash = [sha256.Size]byte{}
			m.ticket.Challenge.Enrollment.DeviceKeyHash = [sha256.Size]byte{}
		}},
		{"empty_session_id", func(m *regTestFixture) { m.grant.Binding.ID = "" }},
		{"padded_session_id", func(m *regTestFixture) { m.grant.Binding.ID = canonicalZeroLast + "==" }},
		{"non_canonical_b64_session_id", func(m *regTestFixture) {
			m.grant.Binding.ID = nonCanonicalSessionID
			m.grant.RenewalChallenge.SessionID = rawZeroLast
		}},
		{"all_zero_session_id", func(m *regTestFixture) {
			m.grant.Binding.ID = base64.RawURLEncoding.EncodeToString(zeroSession[:])
			m.grant.RenewalChallenge.SessionID = zeroSession
		}},
		{"renewal_session_mismatch", func(m *regTestFixture) {
			m.grant.RenewalChallenge.SessionID[0] ^= 0x01
		}},
		{"renewal_wrong_operation", func(m *regTestFixture) {
			m.grant.RenewalChallenge.Operation = LaunchDeviceProof
		}},
		{"renewal_staff_mismatch", func(m *regTestFixture) {
			m.grant.RenewalChallenge.StaffID++
		}},
		{"renewal_enrollment_mismatch", func(m *regTestFixture) {
			m.grant.RenewalChallenge.Enrollment.Generation++
		}},
		{"renewal_zero_nonce", func(m *regTestFixture) {
			m.grant.RenewalChallenge.Nonce = [sha256.Size]byte{}
		}},
		{"launch_wrong_operation", func(m *regTestFixture) {
			m.ticket.Challenge.Operation = RenewDeviceProof
		}},
		{"launch_nonzero_session", func(m *regTestFixture) {
			m.ticket.Challenge.SessionID[0] = 1
		}},
		{"launch_staff_mismatch", func(m *regTestFixture) {
			m.ticket.Challenge.StaffID++
		}},
		{"launch_enrollment_mismatch", func(m *regTestFixture) {
			m.ticket.Challenge.Enrollment.AgentID++
		}},
		{"launch_zero_nonce", func(m *regTestFixture) {
			m.ticket.Challenge.Nonce = [sha256.Size]byte{}
		}},
		{"zero_attempt", func(m *regTestFixture) {
			m.attempt = [milepostAttemptBytes]byte{}
		}},
		{"zero_authority_key", func(m *regTestFixture) {
			m.authorityKey = [ed25519.PublicKeySize]byte{}
		}},
		{"zero_hard_deadline", func(m *regTestFixture) {
			m.grant.Binding.HardDeadline = time.Time{}
		}},
		{"zero_grant_expiry", func(m *regTestFixture) {
			m.grant.ExpiresAt = time.Time{}
		}},
		{"epoch_hard_deadline", func(m *regTestFixture) {
			m.grant.Binding.HardDeadline = time.Unix(0, 0)
			m.grant.ExpiresAt = time.Unix(0, 0)
		}},
		{"overflow_hard_deadline", func(m *regTestFixture) {
			m.grant.Binding.HardDeadline = time.Unix(1<<62, 0)
		}},
		{"grant_after_hard_deadline", func(m *regTestFixture) {
			m.grant.ExpiresAt = m.grant.Binding.HardDeadline.Add(time.Millisecond)
		}},
	}
	for _, tc := range invalidScopes {
		m := fix
		tc.mutate(&m)
		if _, err := newStaffTunnelScope(
			m.grant, m.role, m.attempt, m.ticket.Challenge, m.authorityKey,
			m.viewerOrigin, m.hostOrigin, m.hostSocketTarget,
		); err == nil {
			t.Fatalf("accepted invalid scope %s", tc.name)
		}
	}

	invalidOrigins := []struct {
		name         string
		viewer, host string
		target       string
	}{
		{"empty_viewer", "", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"empty_host", "https://app.frontera.io", "", "wss://tunnel.frontera.io"},
		{"empty_target", "https://app.frontera.io", staffTunnelHostOrigin, ""},
		{"viewer_uses_host_sentinel", staffTunnelHostOrigin, staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_uses_invalid_tld", "https://viewer.invalid", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"target_uses_invalid_tld", "https://app.frontera.io", staffTunnelHostOrigin, "wss://frontera-host.invalid"},
		{"host_loopback_https_ipv4", "https://127.0.0.1:18443", "https://127.0.0.1:19443", "wss://127.0.0.1:20443"},
		{"host_loopback_http_ipv4", "https://127.0.0.1:18443", "http://127.0.0.1:19080", "wss://127.0.0.1:19443"},
		{"host_loopback_https_ipv6", "https://[::1]:18443", "https://[::1]:19443", "wss://[::1]:20443"},
		{"host_loopback_localhost", "https://localhost:3000", "https://localhost:3001", "wss://localhost:3002"},
		{"host_broad_dns_override", "https://app.frontera.io", "https://other-host.frontera.io", "wss://tunnel.frontera.io"},
		{"host_other_invalid_domain", "https://app.frontera.io", "https://other.invalid", "wss://tunnel.frontera.io"},
		{"host_sentinel_with_port", "https://app.frontera.io", "https://frontera-host.invalid:8443", "wss://tunnel.frontera.io"},
		{"host_sentinel_http", "https://app.frontera.io", "http://frontera-host.invalid", "wss://tunnel.frontera.io"},
		{"host_sentinel_trailing_slash", "https://app.frontera.io", "https://frontera-host.invalid/", "wss://tunnel.frontera.io"},
		{"same_dns_authority", "https://app.frontera.io", staffTunnelHostOrigin, "wss://app.frontera.io"},
		{"same_dns_authority_with_port", "https://app.frontera.io:8443", staffTunnelHostOrigin, "wss://app.frontera.io:8443"},
		{"same_loopback_authority", "https://127.0.0.1:18443", staffTunnelHostOrigin, "wss://127.0.0.1:18443"},
		{"loopback_alias_same_port", "https://localhost:18443", staffTunnelHostOrigin, "wss://127.0.0.1:18443"},
		{"loopback_ipv6_alias_same_default_port", "https://127.0.0.1", staffTunnelHostOrigin, "wss://[::1]"},
		{"viewer_non_loopback_http", "http://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_loopback_http_ipv4", "http://127.0.0.1:18080", staffTunnelHostOrigin, "wss://127.0.0.1:19443"},
		{"viewer_loopback_http_ipv6", "http://[::1]:18080", staffTunnelHostOrigin, "wss://[::1]:19443"},
		{"viewer_loopback_http_localhost", "http://localhost:3000", staffTunnelHostOrigin, "wss://localhost:3002"},
		{"target_non_loopback_ws", "https://app.frontera.io", staffTunnelHostOrigin, "ws://tunnel.frontera.io"},
		{"target_loopback_ws_ipv4", "https://127.0.0.1:18443", staffTunnelHostOrigin, "ws://127.0.0.1:19080"},
		{"target_loopback_ws_ipv6", "https://[::1]:18443", staffTunnelHostOrigin, "ws://[::1]:19080"},
		{"target_loopback_ws_localhost", "https://localhost:3000", staffTunnelHostOrigin, "ws://localhost:3002"},
		{"viewer_ws_scheme", "wss://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"target_https_scheme", "https://app.frontera.io", staffTunnelHostOrigin, "https://tunnel.frontera.io"},
		{"uppercase_scheme", "HTTPS://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"uppercase_target_scheme", "https://app.frontera.io", staffTunnelHostOrigin, "WSS://tunnel.frontera.io"},
		{"uppercase_host", "https://App.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"uppercase_target_host", "https://app.frontera.io", staffTunnelHostOrigin, "wss://Tunnel.frontera.io"},
		{"default_https_port", "https://app.frontera.io:443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"default_https_port_loopback", "https://127.0.0.1:443", staffTunnelHostOrigin, "wss://127.0.0.1:9443"},
		{"default_wss_port", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io:443"},
		{"default_wss_port_loopback", "https://127.0.0.1:8443", staffTunnelHostOrigin, "wss://127.0.0.1:443"},
		{"leading_zero_port", "https://app.frontera.io:08443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"zero_port", "https://app.frontera.io:0", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"out_of_range_port", "https://app.frontera.io:65536", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"empty_port", "https://app.frontera.io:", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_trailing_slash", "https://app.frontera.io/", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_path", "https://app.frontera.io/console", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_query", "https://app.frontera.io?x=1", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_fragment", "https://app.frontera.io#frag", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"target_query", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io?x=1"},
		{"target_fragment", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io#frag"},
		{"userinfo", "https://user@app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"percent_escape_host", "https://%61pp.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_subdomain_localhost_alias", "https://app.localhost:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"target_subdomain_localhost_alias", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.localhost:8443"},
		{"viewer_zero_ipv4_alias", "https://0.0.0.0:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"target_unspecified_ipv6_alias", "https://app.frontera.io", staffTunnelHostOrigin, "wss://[::]:8443"},
		{"viewer_ipv4_mapped_ipv6_alias", "https://[::ffff:127.0.0.1]:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_shorthand_ipv4_alias", "https://127.1:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_hex_ipv4_alias", "https://0x7f000001:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_numeric_tld_alias", "https://127.0.0.1.99:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_hex_tld_alias", "https://host.0x7f:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"non_loopback_ipv4", "https://192.168.1.10", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"non_canonical_127_ip", "https://127.0.0.2:8443", staffTunnelHostOrigin, "wss://127.0.0.1:9443"},
		{"non_loopback_ipv6", "https://[2001:db8::1]:8443", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"non_canonical_loopback_ipv6", "https://[0:0:0:0:0:0:0:1]:8443", staffTunnelHostOrigin, "wss://127.0.0.1:9443"},
		{"single_label_dns", "https://intranet", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"trailing_dot_dns", "https://app.frontera.io.", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"trailing_dot_localhost", "https://localhost.:3000", staffTunnelHostOrigin, "wss://localhost:3002"},
		{"leading_hyphen_label", "https://-app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"trailing_hyphen_label", "https://app-.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"target_root_slash", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io/"},
		{"target_path_v1_host", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io/v1/host"},
		{"target_loopback_path", "https://127.0.0.1:18443", staffTunnelHostOrigin, "wss://127.0.0.1:19443/v1/tunnel"},
		{"target_trailing_slash", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io/v1/host/"},
		{"target_double_slash_path", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io//v1"},
		{"target_dot_segment", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io/./v1"},
		{"target_dotdot_segment", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io/v1/../host"},
		{"target_percent_escape", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io/v1%2fhost"},
		{"non_ascii_host", "https://äpp.frontera.io", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_malformed_ace_first_label", "https://xn--0.example", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_malformed_ace_interior_label", "https://app.xn--0.example", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_malformed_ace_final_label", "https://app.example.xn--0", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"target_malformed_ace_first_label", "https://app.frontera.io", staffTunnelHostOrigin, "wss://xn--0.example"},
		{"target_malformed_ace_interior_label", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.xn--0.example"},
		{"target_malformed_ace_final_label", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.example.xn--0"},
		{"viewer_narrow_ascii_ace_first_label", "https://xn--bcher-kva.example", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_narrow_ascii_ace_interior_label", "https://app.xn--bcher-kva.example", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"viewer_narrow_ascii_ace_final_label", "https://app.example.xn--p1ai", staffTunnelHostOrigin, "wss://tunnel.frontera.io"},
		{"target_narrow_ascii_ace_first_label", "https://app.frontera.io", staffTunnelHostOrigin, "wss://xn--bcher-kva.example"},
		{"target_narrow_ascii_ace_interior_label", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.xn--bcher-kva.example"},
		{"target_narrow_ascii_ace_final_label", "https://app.frontera.io", staffTunnelHostOrigin, "wss://tunnel.example.xn--p1ai"},
	}
	for _, tc := range invalidOrigins {
		if _, err := newStaffTunnelScope(
			fix.grant, fix.role, fix.attempt, fix.ticket.Challenge, fix.authorityKey,
			tc.viewer, tc.host, tc.target,
		); !errors.Is(err, errInvalidStaffTunnelOrigin) {
			t.Fatalf("origin case %s err = %v, want invalid origin", tc.name, err)
		}
	}

	// Zero/uninitialized scope and registration challenge checks.
	var zeroScope staffTunnelScope
	if zeroScope.valid() || zeroScope.bindingBytes() != ([sha256.Size]byte{}) {
		t.Fatal("zero staffTunnelScope appeared valid")
	}
	if _, err := newStaffTunnelRegistrationWithClocks(
		zeroScope,
		fix.baseTime.Add(time.Minute),
		fix.baseTime.Add(time.Minute),
		fix.baseTime,
		fix.clock.Now,
		fix.clock.Mono,
	); !errors.Is(err, errInvalidStaffTunnelScope) {
		t.Fatalf("registration with zero scope err = %v", err)
	}

	scope := fix.mustScope(t)
	if _, err := newStaffTunnelRegistrationWithClocks(scope, time.Time{}, fix.grant.ExpiresAt, fix.baseTime, fix.clock.Now, fix.clock.Mono); !errors.Is(err, errInvalidStaffTunnelChallenge) {
		t.Fatalf("zero onlineExpiry err = %v", err)
	}
	if _, err := newStaffTunnelRegistrationWithClocks(scope, fix.baseTime.Add(time.Minute), time.Time{}, fix.baseTime, fix.clock.Now, fix.clock.Mono); !errors.Is(err, errInvalidStaffTunnelChallenge) {
		t.Fatalf("zero grantExpiry err = %v", err)
	}
	if _, err := newStaffTunnelRegistrationWithClocks(scope, fix.baseTime.Add(time.Minute), fix.grant.ExpiresAt, time.Time{}, fix.clock.Now, fix.clock.Mono); !errors.Is(err, errInvalidStaffTunnelChallenge) {
		t.Fatalf("zero issuedAt err = %v", err)
	}

	var nilReg *staffTunnelRegistration
	var uninitReg staffTunnelRegistration
	if err := nilReg.consume(fix.baseTime, scope, fix.hostX25519, fix.hostEd25519, DeviceProof{}); !errors.Is(err, errInvalidStaffTunnelChallenge) {
		t.Fatalf("nil registration consume err = %v", err)
	}
	if err := uninitReg.consume(fix.baseTime, scope, fix.hostX25519, fix.hostEd25519, DeviceProof{}); !errors.Is(err, errInvalidStaffTunnelChallenge) {
		t.Fatalf("uninitialized registration consume err = %v", err)
	}

	reg, err := newStaffTunnelRegistrationWithClocks(
		scope,
		fix.baseTime.Add(45*time.Second),
		fix.grant.ExpiresAt,
		fix.baseTime,
		fix.clock.Now,
		fix.clock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	now := fix.clock.Advance(time.Second)
	validProof := signIndependentRegProof(t, reg.challenge(), fix.hostX25519, fix.hostEd25519, 1)

	if err := reg.consume(time.Time{}, scope, fix.hostX25519, fix.hostEd25519, validProof); !errors.Is(err, errInvalidStaffTunnelChallenge) {
		t.Fatalf("zero consume time err = %v", err)
	}
	if err := reg.consume(now, zeroScope, fix.hostX25519, fix.hostEd25519, validProof); !errors.Is(err, errStaffTunnelScopeMismatch) {
		t.Fatalf("zero expectedScope err = %v", err)
	}

	// Zero and equal host/authority keys must fail before proof consumption.
	var zeroKey [staffTunnelHostKeyBytes]byte
	badKeyPairs := [][2][staffTunnelHostKeyBytes]byte{
		{zeroKey, fix.hostEd25519},
		{fix.hostX25519, zeroKey},
		{zeroKey, zeroKey},
		{fix.hostX25519, fix.hostX25519},
		{fix.authorityKey, fix.hostEd25519},
		{fix.hostX25519, fix.authorityKey},
	}
	for i, pair := range badKeyPairs {
		p := signIndependentRegProof(t, reg.challenge(), pair[0], pair[1], 1)
		if err := reg.consume(now, scope, pair[0], pair[1], p); !errors.Is(err, errInvalidStaffTunnelHostKeys) {
			t.Fatalf("bad key pair %d err = %v, want invalid host keys", i, err)
		}
	}

	// Malformed P-256 proofs and malformed SEC 1 public key with matching SHA-256 fingerprint.
	tamperedSig := slices.Clone(validProof.Signature)
	tamperedSig[63] ^= 0x01
	malformedProofs := []DeviceProof{
		{},
		{PublicKey: validProof.PublicKey},
		{Signature: validProof.Signature},
		{PublicKey: validProof.PublicKey[:64], Signature: validProof.Signature},
		{PublicKey: append(slices.Clone(validProof.PublicKey), 0), Signature: validProof.Signature},
		{PublicKey: validProof.PublicKey, Signature: validProof.Signature[:63]},
		{PublicKey: validProof.PublicKey, Signature: append(slices.Clone(validProof.Signature), 0)},
		{PublicKey: validProof.PublicKey, Signature: make([]byte, 64)},
		{PublicKey: validProof.PublicKey, Signature: tamperedSig},
	}
	for i, mp := range malformedProofs {
		if err := reg.consume(now, scope, fix.hostX25519, fix.hostEd25519, mp); !errors.Is(err, errInvalidStaffTunnelProof) {
			t.Fatalf("malformed proof %d err = %v, want invalid proof", i, err)
		}
	}

	malformedPub := make([]byte, 65)
	malformedPub[0] = 0x04
	malformedFix := fix
	malformedHash := sha256.Sum256(malformedPub)
	malformedFix.grant.Binding.DeviceKeyHash = malformedHash
	malformedFix.grant.RenewalChallenge.Enrollment.DeviceKeyHash = malformedHash
	malformedFix.ticket.Challenge.Enrollment.DeviceKeyHash = malformedHash
	malformedScope := malformedFix.mustScope(t)
	malformedClock := newRegTestClock(fix.baseTime)
	malformedReg, err := newStaffTunnelRegistrationWithClocks(
		malformedScope,
		fix.baseTime.Add(45*time.Second),
		fix.grant.ExpiresAt,
		fix.baseTime,
		malformedClock.Now,
		malformedClock.Mono,
	)
	if err != nil {
		t.Fatal(err)
	}
	malformedNow := malformedClock.Advance(time.Second)
	forged := signIndependentRegProof(t, malformedReg.challenge(), fix.hostX25519, fix.hostEd25519, 1)
	forged.PublicKey = malformedPub
	if err := malformedReg.consume(malformedNow, malformedScope, fix.hostX25519, fix.hostEd25519, forged); !errors.Is(err, errInvalidStaffTunnelProof) {
		t.Fatalf("malformed SEC 1 point with matching hash err = %v, want invalid proof", err)
	}

	// Original registration remains usable after all malformed attempts.
	if err := reg.consume(now, scope, fix.hostX25519, fix.hostEd25519, validProof); err != nil {
		t.Fatalf("consume after malformed attempts failed = %v", err)
	}
}
