package app

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// SecretMask stands for a credential in a configuration shown to people or
// programs (RedactedVersion).
const SecretMask = "********"

// RestoreSecrets completes a configuration edited from a masked copy
// (RedactedVersion): every credential still shown as SecretMask takes the
// live value again, provided it is still for the same thing, its owner as
// versionSecrets names it (the trunk with its address and user, the
// database, the mail server, the webhook, the TURN realm). A masked
// credential whose owner changed is refused, not carried over, because
// restoring it would hand a stored secret to another server: whoever made
// the change gives the credential again.
func RestoreSecrets(edited, live *config.Config) error {
	have := versionSecrets(live)
	used := make([]bool, len(have))
	var p config.Problems
	for _, f := range versionSecrets(edited) {
		if *f.value != SecretMask {
			continue
		}
		found := false
		for i, h := range have {
			if !used[i] && h.owner == f.owner {
				*f.value, used[i], found = *h.value, true, true
				break
			}
		}
		if !found {
			p = append(p, secretField(f.owner)+": enter it again, because what it is for changed (it is shown as "+SecretMask+" and cannot be carried over)")
		}
	}
	if len(p) > 0 {
		return p
	}
	return nil
}

// secretField names a credential versionSecrets lists, as the
// configuration file does.
func secretField(owner [7]string) string {
	switch owner[0] {
	case "sync":
		return "accounts.sync.password"
	case "fax":
		return "tas.fax.email.password"
	case "hook":
		return "routing.hook.secret"
	case "turn":
		return "turn.secret"
	case "turn-user":
		return "turn.users[" + owner[2] + "].password"
	case "trunk":
		return "routing.trunks[" + owner[1] + "].password"
	}
	return owner[0]
}
