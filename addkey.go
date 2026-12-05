package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-piv/piv-go/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// parseSlot parses a PIV slot given in hex: 9a, 9c, 9d, 9e, or 82-95.
func parseSlot(s string) (piv.Slot, error) {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	switch s {
	case "9a":
		return piv.SlotAuthentication, nil
	case "9c":
		return piv.SlotSignature, nil
	case "9d":
		return piv.SlotKeyManagement, nil
	case "9e":
		return piv.SlotCardAuthentication, nil
	}
	n, err := strconv.ParseUint(s, 16, 8)
	if err == nil {
		if slot, ok := piv.RetiredKeyManagementSlot(uint32(n)); ok {
			return slot, nil
		}
	}
	return piv.Slot{}, fmt.Errorf("invalid PIV slot %q (expected 9a, 9c, 9d, 9e, or 82-95)", s)
}

func parseSlots(s string) ([]piv.Slot, error) {
	var slots []piv.Slot
	for _, part := range strings.Split(s, ",") {
		slot, err := parseSlot(part)
		if err != nil {
			return nil, err
		}
		for _, existing := range slots {
			if existing == slot {
				return nil, fmt.Errorf("slot %x listed more than once", slot.Key)
			}
		}
		slots = append(slots, slot)
	}
	return slots, nil
}

// runAddKey generates an additional ECDSA P-384 key in an empty slot of a
// YubiKey that was already configured with -setup, leaving other keys alone.
func runAddKey(yk *piv.YubiKey, slot piv.Slot) {
	if _, err := yk.Certificate(piv.SlotAuthentication); errors.Is(err, piv.ErrNotFound) {
		log.Fatalln("This YubiKey is not set up yet, run yubikey-agent -setup first.")
	} else if err != nil {
		log.Fatalln("Failed to access authentication slot:", err)
	}
	if _, err := yk.Certificate(slot); err == nil {
		log.Fatalf("‼️  Slot %x already contains a key, refusing to overwrite it.", slot.Key)
	} else if !errors.Is(err, piv.ErrNotFound) {
		log.Fatalf("Failed to access slot %x: %v", slot.Key, err)
	}

	fmt.Print("PIN: ")
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Print("\n")
	if err != nil {
		log.Fatalln("Failed to read PIN:", err)
	}
	meta, err := yk.Metadata(string(pin))
	if err != nil {
		log.Fatalln("Failed to read the YubiKey metadata (wrong PIN?):", err)
	}
	if meta.ManagementKey == nil {
		log.Fatalln("No Management Key stored on the YubiKey (was it set up with yubikey-agent?)")
	}
	key := *meta.ManagementKey

	fmt.Println("")
	fmt.Printf("🧪 Generating ECDSA P-384 key in slot %x...\n", slot.Key)

	pub, err := yk.GenerateKey(key, slot, piv.Key{
		Algorithm:   piv.AlgorithmEC384,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: piv.TouchPolicyAlways,
	})
	if err != nil {
		log.Fatalln("Failed to generate key:", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalln("Failed to generate parent key:", err)
	}
	parent := &x509.Certificate{
		Subject: pkix.Name{
			Organization:       []string{"yubikey-agent"},
			OrganizationalUnit: []string{Version},
		},
		PublicKey: priv.Public(),
	}
	template := &x509.Certificate{
		Subject: pkix.Name{
			CommonName: "SSH key",
		},
		NotAfter:     time.Now().AddDate(42, 0, 0),
		NotBefore:    time.Now(),
		SerialNumber: randomSerialNumber(),
		KeyUsage:     x509.KeyUsageKeyAgreement | x509.KeyUsageDigitalSignature,
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	if err != nil {
		log.Fatalln("Failed to generate certificate:", err)
	}
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		log.Fatalln("Failed to parse certificate:", err)
	}
	if err := yk.SetCertificate(key, slot, cert); err != nil {
		log.Fatalln("Failed to store certificate:", err)
	}

	sshKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		log.Fatalln("Failed to generate public key:", err)
	}

	fmt.Println("")
	fmt.Printf("✅ Done! New key generated in slot %x.\n", slot.Key)
	fmt.Println("")
	fmt.Println("🔑 Here's your new SSH public key:")
	os.Stdout.Write(ssh.MarshalAuthorizedKey(sshKey))
	fmt.Println("")
	fmt.Printf("Run the agent with \"-slots %x,9a\" to offer both the new and the old key.\n", slot.Key)
}
