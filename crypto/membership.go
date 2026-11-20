package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
)

type NamedIdentity struct {
	Username string
	Identity Identity
}

type VaultMember struct {
	Name          string
	PasswordBased bool
}

type vaultRecipient struct {
	member    SharedMember
	name      string
	publicKey *ecdh.PublicKey
}

func ListSharedMembers(password []byte, shared Shared, identities []NamedIdentity) ([]VaultMember, error) {
	vaultKey, err := unlockShared(password, shared)
	if err != nil {
		return nil, err
	}
	defer wipeShared(vaultKey[:])
	return listSharedMembers(&vaultKey, shared, identities)
}

func ListSharedMembersForMember(privateKey *ecdh.PrivateKey, shared Shared, identities []NamedIdentity) ([]VaultMember, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return nil, err
	}
	defer wipeShared(vaultKey[:])
	return listSharedMembers(&vaultKey, shared, identities)
}

func listSharedMembers(vaultKey *[32]byte, shared Shared, identities []NamedIdentity) ([]VaultMember, error) {
	if _, err := decryptSharedData(vaultKey, shared); err != nil {
		return nil, err
	}
	recipients, err := resolveVaultRecipients(vaultKey, shared, identities)
	if err != nil {
		return nil, err
	}
	members := make([]VaultMember, 0, len(recipients))
	for _, recipient := range recipients {
		members = append(members, VaultMember{Name: recipient.name, PasswordBased: !isIdentityMember(recipient.member)})
	}
	return members, nil
}

func RemoveSharedIdentity(password []byte, shared Shared, username string, identities []NamedIdentity) (Shared, error) {
	vaultKey, err := unlockShared(password, shared)
	if err != nil {
		return Shared{}, err
	}
	defer wipeShared(vaultKey[:])
	return removeSharedIdentity(&vaultKey, shared, username, identities)
}

func RemoveSharedIdentityForMember(privateKey *ecdh.PrivateKey, shared Shared, username string, identities []NamedIdentity) (Shared, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return Shared{}, err
	}
	defer wipeShared(vaultKey[:])
	return removeSharedIdentity(&vaultKey, shared, username, identities)
}

func removeSharedIdentity(vaultKey *[32]byte, shared Shared, username string, identities []NamedIdentity) (Shared, error) {
	recipients, err := resolveVaultRecipients(vaultKey, shared, identities)
	if err != nil {
		return Shared{}, err
	}
	remaining := make([]vaultRecipient, 0, len(recipients))
	found := false
	for _, recipient := range recipients {
		if isIdentityMember(recipient.member) && recipient.name == username {
			found = true
			continue
		}
		remaining = append(remaining, recipient)
	}
	if !found {
		return Shared{}, errors.New("Member does not have access to this vault")
	}
	return rotateSharedRecipients(vaultKey, shared, remaining)
}

func RemoveSharedPasswordsForMember(privateKey *ecdh.PrivateKey, shared Shared, identities []NamedIdentity) (Shared, error) {
	vaultKey, err := unlockIdentity(privateKey, shared)
	if err != nil {
		return Shared{}, err
	}
	defer wipeShared(vaultKey[:])
	recipients, err := resolveVaultRecipients(&vaultKey, shared, identities)
	if err != nil {
		return Shared{}, err
	}
	remaining := make([]vaultRecipient, 0, len(recipients))
	found := false
	for _, recipient := range recipients {
		if !isIdentityMember(recipient.member) {
			found = true
			continue
		}
		remaining = append(remaining, recipient)
	}
	if !found {
		return Shared{}, errors.New("Vault has no password-based access to remove")
	}
	return rotateSharedRecipients(&vaultKey, shared, remaining)
}

func rotateSharedRecipients(vaultKey *[32]byte, shared Shared, recipients []vaultRecipient) (Shared, error) {
	if len(recipients) == 0 {
		return Shared{}, errors.New("Cannot remove the last vault member")
	}
	secrets, err := decryptSharedData(vaultKey, shared)
	if err != nil {
		return Shared{}, err
	}
	newVaultKey := new([32]byte)
	if _, err := rand.Read(newVaultKey[:]); err != nil {
		return Shared{}, err
	}
	defer wipeShared(newVaultKey[:])
	updated := Shared{Version: shared.Version}
	for _, recipient := range recipients {
		wrapped, err := wrapSharedKey(recipient.publicKey, newVaultKey)
		if err != nil {
			return Shared{}, err
		}
		member := recipient.member
		member.VaultKey = wrapped
		if isIdentityMember(member) {
			member.Name = identityMemberName(newVaultKey, recipient.publicKey)
		}
		updated.Members = append(updated.Members, member)
	}
	updated.Data, updated.Nonce, err = encryptSharedData(newVaultKey, secrets)
	if err != nil {
		return Shared{}, err
	}
	return updated, nil
}

func resolveVaultRecipients(vaultKey *[32]byte, shared Shared, identities []NamedIdentity) ([]vaultRecipient, error) {
	known := make(map[string]vaultRecipient, len(identities))
	for _, identity := range identities {
		if err := ValidateIdentity(identity.Identity); err != nil {
			return nil, err
		}
		publicBytes, _ := base64.StdEncoding.DecodeString(identity.Identity.PublicKey)
		publicKey, err := ecdh.X25519().NewPublicKey(publicBytes)
		if err != nil {
			return nil, err
		}
		identifier := identityMemberName(vaultKey, publicKey)
		if _, exists := known[identifier]; exists {
			return nil, errors.New("Multiple accounts share the same cryptographic identity")
		}
		known[identifier] = vaultRecipient{name: identity.Username, publicKey: publicKey}
	}

	recipients := make([]vaultRecipient, 0, len(shared.Members))
	for _, member := range shared.Members {
		if isIdentityMember(member) {
			identity, found := known[member.Name]
			if !found {
				return nil, errors.New("Cannot resolve all vault members; no changes were made")
			}
			identity.member = member
			recipients = append(recipients, identity)
			continue
		}
		publicBytes, _ := base64.StdEncoding.DecodeString(member.PublicKey)
		publicKey, err := ecdh.X25519().NewPublicKey(publicBytes)
		if err != nil {
			return nil, err
		}
		recipients = append(recipients, vaultRecipient{member: member, name: member.Name, publicKey: publicKey})
	}
	return recipients, nil
}
