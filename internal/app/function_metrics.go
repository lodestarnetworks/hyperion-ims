package app

import (
	"fmt"
	"io"
	"net/netip"
	"runtime"
	"sort"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ipsec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
)

// WriteMetrics writes the node's metrics in Prometheus text form: the
// counters the functions keep, then what is read at the moment of asking
// (transport, transactions, memory, calls, registrations) and each
// function's own state.
func (a *App) WriteMetrics(w io.Writer) {
	a.Env.M.Reg.WriteProm(w)
	a.pressureMetrics(w)
	locked := 0
	if a.Trace.SMSPrivacyLocked() {
		locked = 1
	}
	fmt.Fprintf(w, "# TYPE ims_sms_trace_privacy_locked gauge\nims_sms_trace_privacy_locked %d\n", locked)
	st := &a.TM.Stats
	fmt.Fprintf(w, "# TYPE ims_transport_messages_total counter\nims_transport_messages_total{dir=\"rx\"} %d\nims_transport_messages_total{dir=\"tx\"} %d\n",
		st.RxMessages.Load(), st.TxMessages.Load())
	fmt.Fprintf(w, "# TYPE ims_transport_parse_errors_total counter\nims_transport_parse_errors_total %d\n", st.ParseErrors.Load())
	fmt.Fprintf(w, "# TYPE ims_transport_loopback_total counter\nims_transport_loopback_total %d\n", st.Loopback.Load())
	fmt.Fprintf(w, "# HELP ims_panics_recovered_total Panics contained to one message, connection or call instead of ending the process\n# TYPE ims_panics_recovered_total counter\nims_panics_recovered_total %d\n", safe.Panics())
	srv, cli := a.TL.Counts()
	fmt.Fprintf(w, "# TYPE ims_transactions gauge\nims_transactions{kind=\"server\"} %d\nims_transactions{kind=\"client\"} %d\n", srv, cli)
	fmt.Fprintf(w, "# TYPE ims_transaction_retransmissions_total counter\nims_transaction_retransmissions_total{dir=\"sent\"} %d\nims_transaction_retransmissions_total{dir=\"received\"} %d\n",
		a.TL.Stats.Retransmissions.Load(), a.TL.Stats.RxRetransmissions.Load())
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(w, "# TYPE go_memstats_heap_inuse_bytes gauge\ngo_memstats_heap_inuse_bytes %d\n# TYPE go_memstats_sys_bytes gauge\ngo_memstats_sys_bytes %d\n",
		ms.HeapInuse, ms.Sys)
	fmt.Fprintf(w, "# TYPE go_gc_cycles_total counter\ngo_gc_cycles_total %d\n# TYPE go_gc_pause_seconds_total counter\ngo_gc_pause_seconds_total %g\n",
		ms.NumGC, float64(ms.PauseTotalNs)/1e9)
	fmt.Fprintf(w, "# TYPE go_goroutines gauge\ngo_goroutines %d\n", runtime.NumGoroutine())
	live, answered := a.Calls.Count()
	fmt.Fprintf(w, "# TYPE ims_calls gauge\nims_calls{state=\"live\"} %d\nims_calls{state=\"answered\"} %d\n", live, answered)
	if a.S != nil {
		recs, contacts, subs := a.S.Reg.Counts()
		fmt.Fprintf(w, "# TYPE ims_scscf_registrations gauge\nims_scscf_registrations %d\nims_scscf_contacts %d\nims_scscf_reg_subscriptions %d\n", recs, contacts, subs)
	}
	if a.P != nil {
		ues, prot := a.P.Count()
		fmt.Fprintf(w, "# TYPE ims_pcscf_ues gauge\nims_pcscf_ues %d\nims_pcscf_ues_ipsec %d\n", ues, prot)
	}
	a.FunctionMetrics(w)
}

// FunctionMetrics writes what a monitoring system needs to follow each
// function on its own, although they share one process: whether it is
// serving, how busy it is, and the calls, registrations and sessions it
// holds now. The counters beside them (requests, responses, call legs) are
// in the registry.
func (a *App) FunctionMetrics(w io.Writer) {
	fmt.Fprintf(w, "# TYPE ims_start_time_seconds gauge\nims_start_time_seconds %d\n", a.Started.Unix())

	// A function is up when it is enabled here and has its listeners. One
	// that is not configured on this node has no line at all.
	nodes := a.Engine.Nodes()
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Fn.Name() < nodes[j].Fn.Name() })
	fmt.Fprintln(w, "# TYPE ims_function_up gauge")
	for _, n := range nodes {
		up := 0
		if len(n.Listeners()) > 0 {
			up = 1
		}
		fmt.Fprintf(w, "ims_function_up{function=%q} %d\n", n.Fn.Name(), up)
	}
	relay, _ := a.Env.Anchor("builtin").(*media.Relay)
	if relay != nil {
		fmt.Fprintln(w, `ims_function_up{function="media"} 1`)
	}
	fmt.Fprintln(w, "# TYPE ims_function_requests_active gauge")
	for _, n := range nodes {
		fmt.Fprintf(w, "ims_function_requests_active{function=%q} %d\n", n.Fn.Name(), n.Active.Load())
	}

	// Call legs in progress. A combination with none has no line.
	legs, policy := a.Calls.Legs()
	keys := make([][3]string, 0, len(legs))
	for k := range legs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i][0]+"|"+keys[i][1]+"|"+keys[i][2] < keys[j][0]+"|"+keys[j][1]+"|"+keys[j][2]
	})
	fmt.Fprintln(w, "# TYPE ims_call_legs gauge")
	for _, k := range keys {
		fmt.Fprintf(w, "ims_call_legs{function=%q,leg=%q,state=%q} %d\n", k[0], k[1], k[2], legs[k])
	}

	if a.P != nil {
		fmt.Fprintf(w, "# TYPE ims_pcscf_identities gauge\nims_pcscf_identities %d\n", a.P.Identities())
		// Calls holding a policy session for their media (Rx): each has, or
		// is being given, a dedicated bearer.
		fmt.Fprintf(w, "# TYPE ims_pcscf_rx_sessions gauge\nims_pcscf_rx_sessions %d\n", policy["pcscf"])
		writeSPIMetrics(w, a.IPsec, a.Env.Cfg().PCSCF.IPsec)
	}
	if a.A != nil {
		accounts, contacts := a.A.Counts()
		fmt.Fprintf(w, "# TYPE ims_accounts_registered gauge\nims_accounts_registered %d\n# TYPE ims_accounts_contacts gauge\nims_accounts_contacts %d\n", accounts, contacts)
	}
	if a.T != nil {
		f := a.T.Sessions()
		fmt.Fprintf(w, "# TYPE ims_tas_sessions_total counter\nims_tas_sessions_total %d\n", f.Total)
		fmt.Fprintf(w, "# TYPE ims_tas_sessions gauge\nims_tas_sessions{state=\"active\"} %d\nims_tas_sessions{state=\"peak\"} %d\nims_tas_sessions{state=\"five-minute-peak\"} %d\n", f.Now, f.Peak, f.Peak5)
		fmt.Fprintf(w, "# TYPE ims_tas_session_capacity gauge\nims_tas_session_capacity %d\n", a.T.SessionCapacity())
	}
	if relay != nil {
		writeMediaMetrics(w, relay)
		writeRelayTraffic(w, relay.Traffic())
	}
}

func writeMediaMetrics(w io.Writer, relay *media.Relay) {
	sessions, free, all, pools := relay.Capacity()
	fmt.Fprintf(w, "# TYPE ims_media_relay_sessions gauge\nims_media_relay_sessions %d\n", sessions)
	fmt.Fprintf(w, "# TYPE ims_media_relay_port_pairs gauge\nims_media_relay_port_pairs{state=\"free\"} %d\nims_media_relay_port_pairs{state=\"all\"} %d\n", free, all)
	fmt.Fprintln(w, "# HELP ims_media_relay_pool_pairs RTP and RTCP port pairs by allocator pool, dedicated pools in ascending range order.")
	fmt.Fprintln(w, "# TYPE ims_media_relay_pool_pairs gauge")
	for _, p := range pools {
		fmt.Fprintf(w, "ims_media_relay_pool_pairs{pool=%q,state=\"free\"} %d\n", p.Pool, p.Free)
		fmt.Fprintf(w, "ims_media_relay_pool_pairs{pool=%q,state=\"all\"} %d\n", p.Pool, p.All)
	}
}

func writeSPIMetrics(w io.Writer, manager *ipsec.Manager, cfg config.IPsec) {
	if manager == nil || !cfg.Enabled {
		return
	}
	sides := cfg.Sides()
	ranges := make([][2]uint32, len(sides))
	for i, side := range sides {
		ranges[i] = [2]uint32{side.SPIMin, side.SPIMax}
	}
	// Pool labels contain no addresses, subscriber identifiers or SPIs.
	totals := make(map[string]ipsec.SPIStats)
	for i, stats := range manager.Usage(ranges) {
		family := "unspecified"
		if addr, err := netip.ParseAddr(sides[i].Address); err == nil {
			family = "ipv6"
			if addr.Unmap().Is4() {
				family = "ipv4"
			}
		}
		sum := totals[family]
		sum.Capacity += stats.Capacity
		sum.Allocated += stats.Allocated
		sum.Exhaustions += stats.Exhaustions
		totals[family] = sum
	}
	fmt.Fprintln(w, "# HELP ims_pcscf_ipsec_spis Individual local SPIs, including pending and retiring associations.")
	fmt.Fprintln(w, "# TYPE ims_pcscf_ipsec_spis gauge")
	for _, family := range []string{"ipv4", "ipv6", "unspecified"} {
		if s, ok := totals[family]; ok {
			fmt.Fprintf(w, "ims_pcscf_ipsec_spis{family=%q,state=\"allocated\"} %d\n", family, s.Allocated)
			fmt.Fprintf(w, "ims_pcscf_ipsec_spis{family=%q,state=\"all\"} %d\n", family, s.Capacity)
		}
	}
	fmt.Fprintln(w, "# HELP ims_pcscf_ipsec_spi_exhaustions_total Pair reservations that failed for lack of SPIs in currently configured pools.")
	fmt.Fprintln(w, "# TYPE ims_pcscf_ipsec_spi_exhaustions_total counter")
	for _, family := range []string{"ipv4", "ipv6", "unspecified"} {
		if s, ok := totals[family]; ok {
			fmt.Fprintf(w, "ims_pcscf_ipsec_spi_exhaustions_total{family=%q} %d\n", family, s.Exhaustions)
		}
	}
}
