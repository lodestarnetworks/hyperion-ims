package app

import (
	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
	"strings"
	"testing"
)

func TestPressureMetrics(t *testing.T) {
	var w strings.Builder
	writeCDR(&w, calls.CDRStats{Enabled: true, Degraded: true, Pending: 45, Written: 461, Errors: 2, Dropped: 7})
	writeRating(&w, tas.RatingStatus{Durable: true, Pending: 2, StorageErrors: 3})
	writeRelayTraffic(&w, []media.PoolTraffic{{Pool: "default", RTPPacketsIn: 123, LocalPackets: 41, JitterSamples: 7, JitterMicros: 1000123, SequenceGaps: 12, LossCorrections: 2}, {Pool: "dedicated_1", KernelPackets: 456}})
	b := w.String()
	for _, want := range []string{"ims_cdr_enabled 1", "ims_cdr_degraded 1", "ims_cdr_written_total 461", "ims_cdr_errors_total 2", "ims_cdr_dropped_total 7", "ims_cdr_pending 45", "ims_tas_rating_durable 1", "ims_tas_rating_pending 2", "ims_tas_rating_storage_errors_total 3", `ims_media_rtp_packets_received_total{pool="default"} 123`, `ims_media_rtp_local_packets_total{pool="default"} 41`, `ims_media_rtp_jitter_seconds_total{pool="default"} 1.000123`, `ims_media_rtp_sequence_gaps_total{pool="default"} 12`, `ims_media_rtp_loss_corrections_total{pool="default"} 2`, `ims_media_kernel_packets_total{pool="dedicated_1"} 456`} {
		if strings.Count(b, want+"\n") != 1 {
			t.Errorf("wrong count for %q", want)
		}
	}
}
