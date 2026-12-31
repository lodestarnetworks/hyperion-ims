package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

const frameTime = 20 * time.Millisecond

type audioReport struct {
	Planned    int      `json:"planned"`
	Missed     int      `json:"generator_misses"`
	Sent       int      `json:"sent"`
	Received   int      `json:"received"`
	Lost       int      `json:"lost"`
	Duplicates int      `json:"duplicates"`
	Reordered  int      `json:"reordered"`
	Unexpected int      `json:"unexpected"`
	Late       int      `json:"arrivals_over_20ms_late"`
	WorstRun   int      `json:"longest_missing_or_late_run"`
	SendDelay  *timings `json:"send_delay_ms"`
	Delivery   *timings `json:"send_to_app_ms"`
	Arrival    *timings `json:"scheduled_to_app_ms"`
}

type audioFlow struct {
	id             uint32
	from, to       *net.UDPConn
	dst, source    netip.AddrPort
	sent, received []time.Time
	counts         audioReport
}

func (f *audioFlow) packet(i int) [172]byte {
	var pkt [172]byte
	pkt[0], pkt[1] = 0x80, 8
	binary.BigEndian.PutUint16(pkt[2:], uint16(i+1))
	binary.BigEndian.PutUint32(pkt[4:], uint32(i*160))
	binary.BigEndian.PutUint32(pkt[8:], f.id)
	for j := range pkt[12:] {
		pkt[12+j] = byte(i+j) ^ byte(f.id)
	}
	return pkt
}

// Validate the negotiated source port, direction, sequence, timestamp and
// entire PCMA payload before giving an arrival credit. The ten-minute cap
// keeps a stream below one 16-bit sequence wrap.
func (f *audioFlow) receive() error {
	var buf [2048]byte
	highest := -1
	for {
		n, src, err := f.to.ReadFromUDPAddrPort(buf[:])
		now := time.Now()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err != nil {
			return err
		}
		i := int(binary.BigEndian.Uint16(buf[2:4])) - 1
		if n != 172 || src != f.source || i < 0 || i >= len(f.received) {
			f.counts.Unexpected++
			continue
		}
		want := f.packet(i)
		if !bytes.Equal(buf[:n], want[:]) {
			f.counts.Unexpected++
			continue
		}
		if !f.received[i].IsZero() {
			f.counts.Duplicates++
			continue
		}
		if i < highest {
			f.counts.Reordered++
		}
		highest = max(highest, i)
		f.received[i] = now
	}
}

func (f *audioFlow) summarise(start time.Time) audioReport {
	r := f.counts
	r.Planned = len(f.sent)
	var lag, transit, arrival []time.Duration
	run := 0
	for i, sent := range f.sent {
		due := start.Add(time.Duration(i) * frameTime)
		onTime := false
		if sent.IsZero() {
			r.Missed++
		} else {
			r.Sent++
			lag = append(lag, sent.Sub(due))
			got := f.received[i]
			if got.IsZero() {
				r.Lost++
			} else {
				r.Received++
				transit = append(transit, got.Sub(sent))
				arrival = append(arrival, got.Sub(due))
				onTime = got.Sub(due) <= frameTime
				if !onTime {
					r.Late++
				}
			}
		}
		if onTime {
			run = 0
		} else {
			run++
			r.WorstRun = max(r.WorstRun, run)
		}
	}
	r.SendDelay, r.Delivery, r.Arrival = percentiles(lag), percentiles(transit), percentiles(arrival)
	return r
}

// Paced media is deliberately restricted to two local synthetic devices and
// a pass-through PCMA relay. The receivers run independently of the send
// clock so a slow packet cannot delay the opposite direction or later sends.
func (m *mediaCheck) paced(answer []byte, duration time.Duration, ended <-chan struct{}) ([2]audioReport, error) {
	var reports [2]audioReport
	var offer []byte
	select {
	case offer = <-m.offer:
	default:
		return reports, errors.New("missing callee offer")
	}
	toA, err := m.destination(offer)
	if err != nil {
		return reports, err
	}
	toB, err := m.destination(answer)
	if err != nil {
		return reports, err
	}
	if !m.relay.IsLoopback() || toA == toB || duration < frameTime || duration > 10*time.Minute || duration%frameTime != 0 {
		return reports, errors.New("expected two different lab relay ports and whole frames over at most ten minutes")
	}
	base := rand.Uint32() &^ 1
	flows := []audioFlow{
		{id: base, from: m.a, to: m.b, dst: toB, source: toA},
		{id: base + 1, from: m.b, to: m.a, dst: toA, source: toB},
	}
	n := int(duration / frameTime)
	start := time.Now().Add(10 * time.Millisecond)
	end := start.Add(duration)
	var readers sync.WaitGroup
	var readErrors [2]error
	for i := range flows {
		f := &flows[i]
		f.sent, f.received = make([]time.Time, n), make([]time.Time, n)
		if err := f.to.SetDeadline(end.Add(100 * time.Millisecond)); err != nil {
			return reports, err
		}
	}
	for i := range flows {
		readers.Go(func() {
			defer safe.Handle(nil, "lab RTP reader", func(any) { readErrors[i] = errors.New("RTP receiver stopped") })
			readErrors[i] = flows[i].receive()
		})
	}
	send := func() error {
		for i := range n {
			due := start.Add(time.Duration(i) * frameTime)
			select {
			case <-ended:
				return errors.New("network ended the call during media")
			case <-time.After(time.Until(due)):
			}
			for j := range flows {
				f := &flows[j]
				pkt := f.packet(i)
				at := time.Now()
				if at.Sub(due) >= frameTime {
					continue
				}
				if _, err := f.from.WriteToUDPAddrPort(pkt[:], f.dst); err != nil {
					return err
				}
				f.sent[i] = at
			}
		}
		return nil
	}
	err = send()
	if err != nil {
		for _, f := range flows {
			_ = f.to.SetReadDeadline(time.Now())
		}
	}
	readers.Wait()
	for i := range flows {
		reports[i] = flows[i].summarise(start)
		r := reports[i]
		if r.Missed+r.Lost+r.Unexpected+r.Duplicates > 0 {
			err = errors.Join(err, fmt.Errorf("incomplete or unexpected media in direction %d", i))
		}
	}
	return reports, errors.Join(err, readErrors[0], readErrors[1])
}

// The registration identity itself may be barred for calls. Only dial
// the synthetic telephone alias if the lab actually associated it.
func audioTarget(associated []string) (string, error) {
	const target = "tel:+447700900003"
	for _, uri := range associated {
		if sip.StripAngle(uri) == target {
			return target, nil
		}
	}
	return "", errors.New("callee registration missing the lab telephone alias")
}

func labAudio(args []string) (err error) {
	fs := flag.NewFlagSet("lab-audio", flag.ContinueOnError)
	addr := fs.String("pcscf", "", "isolated lab P-CSCF and media relay IP (127.x.x.x:port)")
	duration := fs.Duration("duration", 10*time.Second, "bidirectional PCMA duration, 1s..10m in 20ms increments")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dst, err := labDestination(*addr)
	if err != nil {
		return err
	}
	if fs.NArg() != 0 || *duration < time.Second || *duration > 10*time.Minute || *duration%frameTime != 0 {
		return errors.New("expected -duration 1s..10m in 20ms increments")
	}
	var users [2]*ua.UA
	for i, id := range []string{"999700000000001", "999700000000003"} {
		tr, e := ua.Listen("127.0.0.1:0")
		if e != nil {
			return e
		}
		defer tr.Close()
		u, e := labUE(tr, id, dst)
		if e != nil {
			return e
		}
		users[i] = u
		register := func(expiry int) error {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return u.Register(ctx, expiry)
		}
		defer func() { err = errors.Join(err, register(0)) }()
		if e := register(3600); e != nil {
			return e
		}
	}
	target, err := audioTarget(users[1].Associated)
	if err != nil {
		return err
	}
	m, err := openMedia(users[0], users[1])
	if err != nil {
		return err
	}
	defer m.a.Close()
	defer m.b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	d, res, err := users[0].Call(ctx, target)
	cancel()
	if err != nil {
		return err
	}
	flows, mediaErr := m.paced(res.Body, *duration, d.Ended)
	select {
	case <-d.Ended:
		err = errors.New("network ended the call early")
	default:
		bye, e := releaseCall(users[0], d)
		if e != nil {
			err = e
		} else if bye.StatusCode != 200 {
			err = fmt.Errorf("BYE %d", bye.StatusCode)
		}
	}
	return errors.Join(err, mediaErr, json.NewEncoder(os.Stdout).Encode(map[string]audioReport{"caller_to_callee": flows[0], "callee_to_caller": flows[1]}))
}
