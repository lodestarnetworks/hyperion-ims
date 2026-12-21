package routing

import (
	"context"
	"regexp"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/pg"
)

// DestinationClass distinguishes an exact owned identity from a prefix routed
// to the home network with optional fallback.
type DestinationClass int

const (
	External DestinationClass = iota
	LocalPrefix
	Owned
	Inactive
	Unavailable
)

func (c DestinationClass) Local() bool { return c == LocalPrefix || c == Owned }

func (c DestinationClass) Rejection() (int, string) {
	switch c {
	case Inactive:
		return 480, "IMS subscriber unavailable"
	case Unavailable:
		return 503, "IMS routing directory unavailable"
	}
	return 0, ""
}

// A directory can distinguish ported numbers inside a shared prefix.
var fullNumber = regexp.MustCompile("^[1-9][0-9]{6,14}$")

func (e *Engine) Classify(method, number string) DestinationClass {
	if e.directory != nil && (method == "INVITE" || method == "MESSAGE") &&
		fullNumber.MatchString(number) && (e.exempt == nil || !e.exempt.MatchString(number)) {
		state := e.directory(number)
		if state == External && e.reserved != nil && e.reserved.MatchString(number) {
			return Owned
		}
		return state
	}
	if e.IsOnNet(number) {
		return LocalPrefix
	}
	return External
}

func directoryLookup(cfg config.AccountSync) func(string) DestinationClass {
	// Bound simultaneous database logins for a busy or unavailable directory.
	slots := make(chan struct{}, 16)
	return func(number string) DestinationClass {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-ctx.Done():
			return Unavailable
		}
		// Classify validates number against fullNumber before it reaches this
		// fixed read-only query. A single statement observes one DB snapshot.
		query := `WITH status AS (
 SELECT count(*) AS n, max(observed_at) AS last FROM hyperion.ims_routing_status
), target AS (
 SELECT active, retired FROM hyperion.ims_routing_directory WHERE msisdn='` + number + `'
)
SELECT CASE
 WHEN n <> 1 OR last IS NULL OR last < now()-interval '120 seconds' OR last > now()+interval '30 seconds' THEN 'unavailable'
 WHEN (SELECT count(*) FROM target) > 1 OR EXISTS (SELECT 1 FROM target WHERE active IS NULL OR retired IS NULL) THEN 'unavailable'
 WHEN EXISTS (SELECT 1 FROM target WHERE active AND NOT retired) THEN 'owned'
 WHEN EXISTS (SELECT 1 FROM target) THEN 'inactive'
 ELSE 'external' END FROM status`
		res, err := pg.ReadOnlyQuery(ctx, cfg.DSN, cfg.Password, cfg.PasswordFile, query)
		if err != nil || len(res.Rows) != 1 || len(res.Rows[0]) != 1 || res.Rows[0][0] == nil {
			return Unavailable
		}
		switch *res.Rows[0][0] {
		case "owned":
			return Owned
		case "inactive":
			return Inactive
		case "external":
			return External
		default:
			return Unavailable
		}
	}
}
