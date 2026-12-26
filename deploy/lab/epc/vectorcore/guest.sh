#!/usr/bin/env bash
# The lab is the only workload in this temporary guest. Refuse other hosts.
set -euo pipefail
[[ $PWD == /lab && -f /lab/vc-mme && $(ip -o link | wc -l) == 1 ]]
grep -q 'rdinit=/init' /proc/cmdline
export MIXED_EPC_LAB=1 GOMAXPROCS=1
mkdir -p /var/run /tmp/smf
ip link set lo up
for i in 2 3 30; do ip addr add "10.77.0.$i/32" dev lo; done
ip netns add up
for pair in 'gw0 s5u' 'ims0 sgi'; do
    set -- $pair
    ip link add "$1" type veth peer name "$2"
    ip link set "$2" netns up
    ip link set "$1" mtu 1800 up
    ip -n up link set "$2" mtu 1800 up
    ethtool -K "$1" tx off >/dev/null
    ip netns exec up ethtool -K "$2" tx off >/dev/null
done
ip -n up link set lo up
ip addr add 10.77.0.31/24 dev gw0
ip addr add 10.77.0.40/32 dev gw0
ip addr add 198.18.0.1/24 dev ims0
ip -n up addr add 10.77.0.41/24 dev s5u
ip -n up addr add 198.18.0.2/24 dev sgi
ip netns exec up sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'
ip route add 10.45.0.0/24 via 198.18.0.2 dev ims0 mtu 1400
for addr in 198.18.0.2 10.77.0.41; do ping -c1 -w2 "$addr" >/dev/null; done

wait_http() {
    for _ in $(seq 100); do
        curl --max-time 1 -fs "$1" -o /dev/null && return
        sleep .1
    done
    echo "Timeout reaching $1" >&2
    return 1
}
wait_log() {
    for _ in $(seq 200); do
        grep -Fiq "$2" "$1.log" && return
        sleep .1
    done
    echo "Timeout waiting for $1 to report $2" >&2
    return 1
}
./vc-hss -c hss.yaml >hss.log 2>&1 &
wait_http http://127.0.0.1:8080/api/v1/apn
python3 provision.py
pcrf=no
if [[ -f voice-bearers ]]; then
    pcrf=yes
    export IMS_VOICE_BEARER=1 IMS_NAS_FIRST=1
fi
./hyperion-ims setup -yes -config ims.yaml -mcc 001 -mnc 01 -country-code 44 \
    -ue-address 198.18.0.1 -core-address 127.0.0.1 -hss 127.0.0.1:3868 \
    -hss-realm epc.mnc001.mcc001.3gppnetwork.org -pcrf "$pcrf" -ipsec no -services no \
    -media-ports 30000-30999 -on-net 447700900 -reg-event >/dev/null
./hyperion-ims -config ims.yaml -check
./hyperion-ims -config ims.yaml >ims.log 2>&1 &
ip netns exec up ./vectorcore-upf -c upf.yaml -d >upf.log 2>&1 &
./vectorcore-sgw-u -c sgw-u.yaml -d >sgwu.log 2>&1 &
wait_log upf 'UPF ready'
wait_log sgwu 'SGW-U ready'
./vectorcore-smf -c smf.yaml -d >smf.log 2>&1 &
./vectorcore-sgw-c -c sgw-c.yaml -d >sgwc.log 2>&1 &
./vc-mme -c mme.yaml -d >mme.log 2>&1 &
wait_log sgwc 'PFCP association established'
wait_log smf 'PFCP: association established'
wait_log mme "s1ap: SCTP listening"
wait_http "http://127.0.0.1:19080/readyz?diameter=1"
sleep 3

export MIXED_EPC_ECHO=/lab/bearer.py IMS_PROBE=/lab/hyperion-ims-probe
export IMS_DOMAIN=ims.mnc001.mcc001.3gppnetwork.org IMS_INITIAL_PCO=1
export IMS_IMSI=001010000000001 IMS_SECOND_IMSI=001010000000003 IMS_TO=tel:+447700900003
export IMS_APN=ims IMS_PCSCF=198.18.0.1 IMS_RTP=1 REQUIRE_PCO=1 REQUIRE_QCI5=1 REQUIRE_NOTIFY=1
./radio -test.v -test.run '^TestMixedEPC$' -test.timeout 70s
curl -fsS http://127.0.0.1:19080/metrics >metrics.txt
grep -E '^ims_(auth_total|diameter_requests_total|media_rtp_packets_.*total|media_relay_sessions|calls\{)' metrics.txt
grep -Fxq 'ims_calls{state="live"} 0' metrics.txt
grep -Fxq 'ims_media_relay_sessions 0' metrics.txt
if [[ -f voice-bearers ]]; then
    grep -Fxq 'ims_diameter_requests_total{app="Rx",command="AAR",result="2001"} 2' metrics.txt
    grep -Fxq 'ims_diameter_requests_total{app="Rx",command="STR",result="2001"} 2' metrics.txt
    [[ $(grep -Fc 'S5/S8-C: dedicated bearer created' smf.log) == 2 ]]
    [[ $(grep -Fc 'S5/S8-C: dedicated bearers deleted' smf.log) == 2 ]]
    if grep -Fq 'dedicated bearer UPF release failed' smf.log; then
        echo 'SMF could not release a dedicated bearer in the UPF.' >&2
        exit 1
    fi
    echo 'VectorCore SMF created and removed both dedicated voice bearers.'
fi
