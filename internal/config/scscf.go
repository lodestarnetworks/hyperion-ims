package config

// The S-CSCF refuses a registration whose public identity the HSS profile
// of the authenticated private identity does not list (TS 29.228 §6.1.2,
// TS 24.229 §5.4.1.2.2), except a handset's temporary public identity
// (TS 23.003 §13.4B). scscf.impu_check: log registers such identities and
// reports them instead, for an HSS whose profiles leave them out until
// they are corrected. The setting is left empty rather than filled in, so
// that a configuration file written by this version still loads in an
// earlier one.
const (
	IMPUCheckEnforce = "enforce"
	IMPUCheckLog     = "log"
)

// IMPUCheckLogOnly reports whether a public identity missing from the
// subscriber's profile is registered and reported rather than refused.
func (s SCSCF) IMPUCheckLogOnly() bool { return s.IMPUCheck == IMPUCheckLog }

func (c *Config) validateSCSCF(add func(string, ...any)) {
	switch c.SCSCF.IMPUCheck {
	case "", IMPUCheckEnforce, IMPUCheckLog:
	default:
		add("scscf.impu_check must be enforce or log")
	}
}
