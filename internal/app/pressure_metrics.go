package app

import (
	"fmt"
	"io"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"lodestarnetworks.co.uk/hyperion-ims/internal/timerwheel"
)

// Write only finite, operator-defined label sets. Scrapes must not iterate
// through subscribers, copy media snapshots or take packet-path locks.
func (a *App) pressureMetrics(w io.Writer) {
	usage := a.TL.Usage()
	for _, x := range []struct{ key, kind string }{{"in_use", "gauge"}, {"capacity", "gauge"}, {"rejected_total", "counter"}} {
		fmt.Fprintf(w, "# TYPE ims_admission_%s %s\n", x.key, x.kind)
		for _, u := range usage {
			value := uint64(u.Used)
			switch x.key {
			case "capacity":
				value = uint64(u.Max)
			case "rejected_total":
				value = u.Refused
			}
			fmt.Fprintf(w, "ims_admission_%s{resource=%q,class=%q} %d\n", x.key, u.Resource, u.Class, value)
		}
	}
	ticks, inline := timerwheel.Default.Stats()
	fmt.Fprintf(w, "# TYPE ims_timer_catchup_ticks_total counter\nims_timer_catchup_ticks_total %d\n", ticks)
	fmt.Fprintf(w, "# TYPE ims_timer_inline_callbacks_total counter\nims_timer_inline_callbacks_total %d\n", inline)
	if a.Calls != nil {
		writeCDR(w, a.Calls.Stats())
	}
	if a.T != nil {
		writeRating(w, a.T.RatingStatus())
	}
	if a.A != nil {
		v := a.A.SnapshotStatus()
		var stamp int64
		var dirty float64
		if !v.LastSuccess.IsZero() {
			stamp = v.LastSuccess.Unix()
		}
		if !v.DirtySince.IsZero() {
			dirty = max(0, time.Since(v.DirtySince).Seconds())
		}
		for _, g := range []struct {
			name  string
			value float64
		}{
			{"dirty_seconds", dirty}, {"timestamp_seconds", float64(stamp)}, {"duration_seconds", v.Duration.Seconds()},
			{"interval_seconds", a.Env.Cfg().Accounts.BindingSnapshotInterval.Seconds()},
		} {
			fmt.Fprintf(w, "# TYPE ims_accounts_snapshot_%s gauge\nims_accounts_snapshot_%s %f\n", g.name, g.name, g.value)
		}
		for _, c := range []struct {
			name  string
			value uint64
		}{
			{"publications", v.Publications}, {"failures", v.Failures}, {"bytes", v.Bytes},
		} {
			fmt.Fprintf(w, "# TYPE ims_accounts_snapshot_%s_total counter\nims_accounts_snapshot_%s_total %d\n", c.name, c.name, c.value)
		}
	}
	if a.A != nil && a.Env.Cfg().Accounts.Sync.DSN != "" {
		last := a.A.LastSync()
		var ok, skipped int
		var stamp int64
		age := int64(-1)
		if last != nil {
			if last.OK {
				ok = 1
			}
			skipped = last.Skipped
			stamp = last.At.Unix()
			age = max(int64(0), int64(time.Since(last.At)/time.Second))
		}
		fmt.Fprintf(w, "# TYPE ims_accounts_sync_ok gauge\nims_accounts_sync_ok %d\n# TYPE ims_accounts_sync_timestamp_seconds gauge\nims_accounts_sync_timestamp_seconds %d\n# TYPE ims_accounts_sync_skipped gauge\nims_accounts_sync_skipped %d\n# TYPE ims_accounts_sync_age_seconds gauge\nims_accounts_sync_age_seconds %d\n", ok, stamp, skipped, age)
	}
}
func pressureFlag(v bool) int {
	if v {
		return 1
	}
	return 0
}
func writeCDR(w io.Writer, r calls.CDRStats) {
	for _, g := range []struct {
		label string
		v     int
	}{
		{"enabled", pressureFlag(r.Enabled)}, {"degraded", pressureFlag(r.Degraded)}, {"pending", r.Pending}, {"capacity", r.Capacity},
	} {
		fmt.Fprintf(w, "# TYPE ims_cdr_%s gauge\nims_cdr_%s %d\n", g.label, g.label, g.v)
	}
	for _, c := range []struct {
		label string
		v     uint64
	}{
		{"written", r.Written}, {"errors", r.Errors}, {"dropped", r.Dropped},
	} {
		fmt.Fprintf(w, "# TYPE ims_cdr_%s_total counter\nims_cdr_%s_total %d\n", c.label, c.label, c.v)
	}
}
func writeRating(w io.Writer, r tas.RatingStatus) {
	for _, g := range []struct {
		label string
		v     int
	}{
		{"track_grants", pressureFlag(r.TrackGrants)}, {"unresolved", r.Unresolved},
		{"enabled", pressureFlag(r.Enabled)}, {"durable", pressureFlag(r.Durable)}, {"blocked", pressureFlag(r.Blocked)}, {"degraded", pressureFlag(r.Degraded)},
		{"authorizing", r.Authorizing}, {"active", r.Active}, {"pending", r.Pending}, {"retrying", r.Retrying}, {"completing", r.Completing},
		{"authorization_capacity", r.MaxAuthorizing}, {"completion_workers", r.CompletionWorkers}, {"outstanding_capacity", r.MaxOutstanding},
	} {
		fmt.Fprintf(w, "# TYPE ims_tas_rating_%s gauge\nims_tas_rating_%s %d\n", g.label, g.label, g.v)
	}
	for _, c := range []struct {
		label string
		v     uint64
	}{
		{"rejected", r.Rejected}, {"authorization_failures", r.AuthorizationFailures}, {"completion_failures", r.CompletionFailures},
		{"completed", r.Completed}, {"recovered", r.Recovered}, {"storage_errors", r.StorageErrors},
	} {
		fmt.Fprintf(w, "# TYPE ims_tas_rating_%s_total counter\nims_tas_rating_%s_total %d\n", c.label, c.label, c.v)
	}
}

func writeRelayTraffic(w io.Writer, pools []media.PoolTraffic) {
	// Keep metric names independent of interface or caller configuration.
	fields := []struct {
		name, help string
		value      func(media.PoolTraffic) uint64
	}{
		{"rtp_local_packets", "RTP packets delivered directly between two local anchors.", func(p media.PoolTraffic) uint64 { return p.LocalPackets }},
		{"rtp_packets_received", "Accepted RTP packets received in userspace.", func(p media.PoolTraffic) uint64 { return p.RTPPacketsIn }},
		{"rtp_bytes_received", "Accepted RTP UDP payload bytes, including SRTP.", func(p media.PoolTraffic) uint64 { return p.RTPBytesIn }},
		{"rtp_packets_sent", "Userspace RTP deliveries, including generated audio and local hops.", func(p media.PoolTraffic) uint64 { return p.RTPPacketsOut }},
		{"rtp_bytes_sent", "Userspace RTP bytes delivered, including local hops.", func(p media.PoolTraffic) uint64 { return p.RTPBytesOut }},
		{"source_drops", "Datagrams from elsewhere than the party the stream learnt or expects.", func(p media.PoolTraffic) uint64 { return p.SourceDrops }},
		{"non_media_drops", "Datagrams from a party that are not media for their stream, neither relayed nor learnt from.", func(p media.PoolTraffic) uint64 { return p.NonMediaDrops }},
		{"destination_refused", "Media addresses in SDP the relay does not send to (this node's other services, signalling ports, denied networks).", func(p media.PoolTraffic) uint64 { return p.DestinationRefused }},
		{"srtp_drops", "Secure media datagrams dropped.", func(p media.PoolTraffic) uint64 { return p.SRTPDrops }},
		{"no_peer_drops", "Media datagrams without a ready peer.", func(p media.PoolTraffic) uint64 { return p.NoPeerDrops }},
		{"read_errors", "Media datagram read failures.", func(p media.PoolTraffic) uint64 { return p.ReadErrors }},
		{"write_errors", "Media datagram write failures.", func(p media.PoolTraffic) uint64 { return p.WriteErrors }},
		{"rtp_sequence_gaps", "Increases in estimated missing RTP packets.", func(p media.PoolTraffic) uint64 { return p.SequenceGaps }},
		{"rtp_loss_corrections", "Downward corrections to missing packet estimates.", func(p media.PoolTraffic) uint64 { return p.LossCorrections }},
		{"rtp_jitter_samples", "RTP jitter observations with a known clock.", func(p media.PoolTraffic) uint64 { return p.JitterSamples }},
		{"kernel_packets", "Harvested in-kernel datagrams including RTCP.", func(p media.PoolTraffic) uint64 { return p.KernelPackets }},
		{"kernel_bytes", "Harvested in-kernel ingress bytes including headers.", func(p media.PoolTraffic) uint64 { return p.KernelBytes }},
	}
	for _, f := range fields {
		name := "ims_media_" + f.name + "_total"
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, f.help, name)
		for _, p := range pools {
			fmt.Fprintf(w, "%s{pool=%q} %d\n", name, p.Pool, f.value(p))
		}
	}
	fmt.Fprintln(w, "# HELP ims_media_rtp_jitter_seconds_total Sum of RTP interarrival jitter observations in seconds.\n# TYPE ims_media_rtp_jitter_seconds_total counter")
	for _, p := range pools {
		fmt.Fprintf(w, "ims_media_rtp_jitter_seconds_total{pool=%q} %d.%06d\n", p.Pool, p.JitterMicros/1000000, p.JitterMicros%1000000)
	}
}
