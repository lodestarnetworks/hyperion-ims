#!/usr/bin/env python3
"""Two synthetic LTE UEs, an isolated Open5GS EPC, and Hyperion IMS.

Run as an ordinary user on Linux. See the accompanying setup guide.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

import pymongo
import yaml


def checked(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


class Lab:
    def __init__(self, args):
        self.args = args
        self.root = args.open5gs.resolve(strict=True)
        self.bin = args.bin.resolve(strict=True)
        self.bearer = Path(__file__).with_name('bearer.py').resolve(strict=True)
        self.domain = args.domain
        self.work = Path(tempfile.mkdtemp(prefix='open5gs-', dir=Path.cwd()))
        self.children = []
        self.db = self.work / 'db'
        self.pcscf = '198.18.0.1'
        self.plmn = {'mcc': '001', 'mnc': '01'}

    def start(self, name, *command, env=None):
        with (self.work / f'{name}.log').open('wb') as log:
            p = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env)
        self.children.append((name, p))

    def wait_log(self, name, marker):
        path = self.work / f'{name}.log'
        for _ in range(200):
            for child, p in self.children:
                if p.poll() is not None:
                    raise RuntimeError(f'{child} stopped early, see {self.work}/{child}.log')
            if marker in path.read_text(errors='replace'):
                return
            time.sleep(0.1)
        raise RuntimeError(f'Timed out waiting for {marker} in {path}')

    def network(self):
        if len(subprocess.check_output(['ip', '-o', 'link']).splitlines()) != 1:
            raise RuntimeError('Expected a fresh network namespace')
        checked('ip', 'link', 'set', 'lo', 'up')
        for host in [2, 3, 30, 31, 40, 41]:
            checked('ip', 'addr', 'add', f'10.77.0.{host}/32', 'dev', 'lo')
        checked('ip', 'addr', 'add', self.pcscf + '/32', 'dev', 'lo')
        checked('ip', 'tuntap', 'add', 'ogstun', 'mode', 'tun')
        checked('ip', 'addr', 'add', '10.45.0.1/16', 'dev', 'ogstun')
        checked('ip', 'link', 'set', 'ogstun', 'up')

    def mongo(self):
        self.db.mkdir()
        self.start('mongo', 'mongod', '--bind_ip', '127.0.0.1', '--port', '27017',
                   '--dbpath', self.db, '--nounixsocket', '--wiredTigerCacheSizeGB', '0.25')
        with pymongo.MongoClient('mongodb://127.0.0.1:27017', serverSelectionTimeoutMS=15000) as client:
            for n in (1, 3):
                sub = json.loads(Path(__file__).with_name('open5gs-subscriber.json').read_text())
                sub.update(imsi=f'00101000000000{n}', msisdn=[f'44770090000{n}'])
                if self.args.rx:
                    # No static flow filter. The PCRF installs the call's flows via Rx and Gx.
                    rate = {'downlink': {'value': 96, 'unit': 1}, 'uplink': {'value': 96, 'unit': 1}}
                    sub['slice'][0]['session'][0]['pcc_rule'] = [
                        {'qos': {'index': 1, 'arp': {'priority_level': 2,
                          'pre_emption_capability': 1, 'pre_emption_vulnerability': 1},
                          'mbr': rate, 'gbr': rate}, 'flow': []}]
                client.open5gs.subscribers.insert_one(sub)

    def open5gs(self, role):
        ogs = self.root
        package = (ogs / 'usr/bin/open5gs-hssd').is_file()
        prefix = ogs / 'usr' if package else ogs
        libs = prefix / 'lib/x86_64-linux-gnu'
        data = yaml.safe_load((ogs / f'etc/open5gs/{role}.yaml').read_text())
        data.pop('logger', None)
        data['global']['max']['ue'] = 32
        if 'db_uri' in data:
            data['db_uri'] = 'mongodb://127.0.0.1:27017/open5gs'
        cfg = data[role]
        if 'freeDiameter' in cfg:
            conf = (ogs / f'etc/freeDiameter/{role}.conf').read_text()
            if package:
                conf = conf.replace('/etc/open5gs/tls/', f'{ogs}/etc/open5gs/tls/')
                conf = conf.replace('/usr/lib/x86_64-linux-gnu/freeDiameter/', f'{libs}/freeDiameter/')
            conf = 'TcTimer = 2;\n' + conf
            if role == 'hss':
                for function in ['icscf', 'scscf']:
                    conf += f'\nConnectPeer = "{function}.{self.domain}" {{ ConnectTo = "127.0.0.1"; No_SCTP; No_TLS; }};\n'
            if self.args.rx and role == 'pcrf':
                conf += f'\nConnectPeer = "pcscf.{self.domain}" {{ ConnectTo = "127.0.0.1"; No_SCTP; No_TLS; }};\n'
            path = self.work / f'{role}.conf'
            path.write_text(conf)
            cfg['freeDiameter'] = str(path)
        if role == 'mme':
            for field in ['gummei', 'tai']:
                cfg[field][0]['plmn_id'] = self.plmn
            cfg['s1ap']['server'][0]['address'] = '10.77.0.2'
            cfg['gtpc']['server'][0]['address'] = '10.77.0.2'
            cfg['gtpc']['client']['sgwc'][0]['address'] = '10.77.0.30'
            cfg['gtpc']['client']['smf'][0]['address'] = '10.77.0.40'
        if role == 'nrf':
            cfg['serving'][0]['plmn_id'] = self.plmn
        if role == 'sgwc':
            cfg['gtpc']['server'][0]['address'] = '10.77.0.30'
        if role == 'smf':
            cfg['sbi']['client'] = {'nrf': [{'uri': 'http://127.0.0.10:7777'}]}
            cfg['gtpc']['server'][0]['address'] = '10.77.0.40'
            cfg['p-cscf'] = [self.pcscf]
        if role in {'smf', 'upf'}:
            cfg['session'] = [dict(subnet='10.45.0.0/16', gateway='10.45.0.1', dnn='ims')]
        if role in {'sgwu', 'upf'}:
            cfg['gtpu']['server'][0]['address'] = '10.77.0.31' if role == 'sgwu' else '10.77.0.41'
        path = self.work / f'{role}.yaml'
        path.write_text(yaml.safe_dump(data))
        self.start(role, prefix / f'bin/open5gs-{role}d', '-c', path,
                   env={**os.environ, 'LD_LIBRARY_PATH': str(libs)})

    def ims(self):
        cfg = self.work / 'ims.yaml'
        ims = self.bin / 'hyperion-ims'
        checked(ims, 'setup', '-yes', '-domain', self.domain, '-config', cfg, '-mcc', '001',
                '-mnc', '01', '-country-code', '44', '-ue-address', self.pcscf,
                '-core-address', '127.0.0.1', '-hss', '127.0.0.8:3868',
                '-hss-realm', 'localdomain', '-pcrf', 'no', '-ipsec', 'no',
                '-services', 'no', '-on-net', '4477009', '-reg-event',
                *(['-open5gs-280-imsi-only'] if self.args.open5gs_280_imsi_only else []),
                stdout=subprocess.DEVNULL)
        c = yaml.safe_load(cfg.read_text())
        if self.args.rx:
            c['diameter']['peers'].append(dict(
                host='pcrf.localdomain', realm='localdomain', address='127.0.0.9:3868',
                transport='tcp', applications=['Rx']))
            c['pcscf']['rx'].update(
                enabled=True, pcrf_realm='localdomain', pcrf_host='pcrf.localdomain',
                signalling_aar=False, charging_id=True)
        c['data']['dir'] = str(self.work / 'data')
        cfg.write_text(yaml.safe_dump(c))
        checked(ims, '-config', cfg, '-check')
        self.start('ims', ims, '-config', cfg)
        for role in ['icscf', 'scscf']:
            self.wait_log('hss', f"CONNECTED TO '{role}.{self.domain}'")
        self.wait_log('ims', 'Hyperion IMS running')
        if self.args.rx:
            self.wait_log('pcrf', f"CONNECTED TO 'pcscf.{self.domain}'")

    def run(self):
        print(f'Isolated lab logs in {self.work}', flush=True)
        self.network()
        if self.args.trace:
            self.start('trace', 'dumpcap', '-q', '-p', '-i', 'lo', '-s', '0',
                       '-a', 'duration:150', '-w', self.work / 'trace.pcapng',
                       '-f', 'sctp or udp port 2123 or udp port 2152 or udp port 8805 or tcp port 3868')
        self.mongo()
        for name in ['hss', 'nrf', 'pcrf', 'upf', 'smf', 'sgwu', 'sgwc']:
            self.open5gs(name)
        self.wait_log('smf', 'PFCP associated')
        self.wait_log('smf', "CONNECTED TO 'pcrf.localdomain'")
        self.wait_log('sgwc', 'PFCP associated')
        self.open5gs('mme')
        self.wait_log('mme', "CONNECTED TO 'hss.localdomain'")
        self.ims()
        env = dict(os.environ, IMS_VOICE_BEARER='1' if self.args.rx else '0',
                   IMS_INITIAL_PCO='0', MIXED_EPC_LAB='1', MIXED_EPC_ECHO=str(self.bearer),
                   IMS_PROBE=str(self.bin / 'hyperion-ims-probe'), IMS_IMSI='001010000000001',
                   IMS_SECOND_IMSI='001010000000003', IMS_TO='tel:+447700900003',
                   IMS_DOMAIN=self.domain, IMS_APN='ims', IMS_PCSCF=self.pcscf,
                   IMS_MCC='001', IMS_MNC='01', REQUIRE_PCO='1', REQUIRE_QCI5='1', IMS_RTP='1')
        p = subprocess.run([self.bin / 'radio', '-test.v', '-test.run', '^TestMixedEPC$',
                            '-test.timeout', '60s'], env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (self.work / 'radio.log').write_text(p.stdout)
        print(p.stdout, flush=True)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open('http://127.0.0.1:19080/metrics', timeout=2) as f:
            metrics = f.read().decode()
        (self.work / 'metrics.txt').write_text(metrics)
        p.check_returncode()
        for marker in ['--- PASS: TestMixedEPC', 'SUBSCRIBE reg: 200', 'NOTIFY received: 1',
                       'RTP: 10 PCMA packets verified in each direction', 'BYE: 200', 'MESSAGE: 200', 'callee received 1']:
            if marker not in p.stdout:
                raise RuntimeError(f'Missing {marker}')
        if p.stdout.count('EBI 5, QCI 5') != 2 or p.stdout.count('detached and S1 context released') != 2:
            raise RuntimeError('Expected two IMS bearers and two clean detachments')
        expected = [
            'ims_auth_total{result="success"} 4',
            'ims_diameter_requests_total{app="Cx",command="MAR",result="2001"} 4',
            'ims_diameter_requests_total{app="Cx",command="SAR",result="2001"} 4',
            'ims_media_rtp_packets_received_total{pool="default"} 40',
            'ims_media_rtp_packets_sent_total{pool="default"} 40',
        ]
        if self.args.rx:
            expected.extend([
                'ims_diameter_requests_total{app="Rx",command="AAR",result="2001"} 2',
                'ims_diameter_requests_total{app="Rx",command="STR",result="2001"} 2',
            ])
        for counter in expected:
            if counter not in metrics.splitlines():
                raise RuntimeError(f'Expected metric {counter}')
        for line in metrics.splitlines():
            if line.startswith(('ims_auth_total', 'ims_diameter_requests_total', 'ims_media_')):
                print(line)
        time.sleep(1)

    def close(self):
        for name, child in reversed(self.children):
            if child.poll() is None:
                child.send_signal(signal.SIGINT if name == 'trace' else signal.SIGTERM)
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        if self.db.exists():
            shutil.rmtree(self.db)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--open5gs', type=Path, required=True)
    parser.add_argument('--bin', type=Path, required=True)
    parser.add_argument('--domain', choices=['ims.example.test', 'ims.mnc001.mcc001.3gppnetwork.org'],
                        default='ims.example.test')
    parser.add_argument('--trace', action='store_true')
    parser.add_argument('--open5gs-280-imsi-only', action='store_true',
                        help='Select the Open5GS 2.8.0 Cx User-Name workaround')
    parser.add_argument('--rx', action='store_true',
                        help='Request and verify a dedicated QCI 1 bearer for each UE')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.inside:
        if os.getuid() == 0:
            sys.exit('Run this lab as an ordinary user')
        os.execvp('unshare', ['unshare', '-Urnmpf', '--mount-proc', '--kill-child',
                              sys.executable, __file__, *sys.argv[1:], '--inside'])
    if os.getpid() != 1 or os.getuid() != 0:
        sys.exit('Expected isolated user and PID namespaces')
    os.umask(0o077)
    os.environ.pop('HIMS_ADMIN_PASSWORD', None)
    lab = Lab(args)
    try:
        lab.run()
    finally:
        lab.close()
    if args.rx:
        print('PASS: Rx, both QCI 1 voice bearers, two-way RTP and bearer release')
    print('PASS: Open5GS LTE attach, IMS registration, two-way media, messaging and detach')


if __name__ == '__main__':
    main()
