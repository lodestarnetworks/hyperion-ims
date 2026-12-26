package config

// validateDiameter checks the addresses Diameter peers may connect from.
func (c *Config) validateDiameter(add func(string, ...any)) {
	for _, pr := range c.Diameter.Peers {
		for _, s := range pr.Sources {
			if _, err := ParsePrefix(s); err != nil {
				add("Diameter peer %s: source %q must be an IP address or network", pr.Host, s)
			}
		}
	}
}
