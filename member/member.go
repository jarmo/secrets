package member

import (
	"crypto/ecdh"
	"errors"
	"regexp"

	"github.com/jarmo/secrets/crypto"
)

type Member struct {
	Version  int
	Username string
	Identity crypto.Identity
}

var validUsername = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func New(username string, password []byte) (Member, error) {
	if !validUsername.MatchString(username) {
		return Member{}, errors.New("Invalid member username")
	}
	identity, err := crypto.NewIdentity(password)
	if err != nil {
		return Member{}, err
	}
	return Member{Version: 1, Username: username, Identity: identity}, nil
}

func (member Member) Validate() error {
	if member.Version != 1 || !validUsername.MatchString(member.Username) {
		return errors.New("Invalid member record")
	}
	return crypto.ValidateIdentity(member.Identity)
}

func (member Member) Unlock(password []byte) (*ecdh.PrivateKey, error) {
	if err := member.Validate(); err != nil {
		return nil, err
	}
	return crypto.UnlockIdentity(password, member.Identity)
}

func (member Member) ChangePassword(currentPassword, newPassword []byte) (Member, error) {
	if err := member.Validate(); err != nil {
		return Member{}, err
	}
	identity, err := crypto.ChangeIdentityPassword(currentPassword, newPassword, member.Identity)
	if err != nil {
		return Member{}, err
	}
	member.Identity = identity
	return member, nil
}
