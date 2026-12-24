"""Manual live acceptance: isolated core only; never reload the user's core."""
import concurrent.futures
import copy
import http.client
import importlib.util
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.parse

spec = importlib.util.spec_from_file_location('guard', Path(__file__).parents[1] / 'guard.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class Controller(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=5)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect(self.path)


def api(path, method, resource, body=None):
    connection = Controller(path)
    try:
        connection.request(method, resource, body=json.dumps(body) if body is not None else None,
                           headers={'Content-Type': 'application/json'})
        response = connection.getresponse()
        raw = response.read()
        if not 200 <= response.status < 300:
            raise RuntimeError('Isolated controller rejected request')
        return json.loads(raw) if raw else None
    finally:
        connection.close()


def request(port, controller, host, path='/', read_body=False, target=None):
    evidence = []
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=7) as stream:
            authority = (target or host) + ':443'
            stream.sendall(('CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' %
                            (authority, authority)).encode())
            headers = b''
            while b'\r\n\r\n' not in headers:
                chunk = stream.recv(1)
                if not chunk:
                    raise OSError('CONNECT closed')
                headers += chunk
            if not headers.startswith(b'HTTP/1.1 200'):
                raise OSError('CONNECT rejected')
            evidence = [{'host': c['metadata'].get('host'), 'chains': c['chains'],
                         'rule': c['rule']} for c in (api(controller, 'GET', '/connections')['connections'] or [])
                        if c['metadata'].get('host') == host]
            with ssl.create_default_context().wrap_socket(stream, server_hostname=host) as tls:
                tls.settimeout(15)
                tls.sendall(('GET %s HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n' %
                             (path, host)).encode())
                response = http.client.HTTPResponse(tls)
                response.begin()
                evidence = [{'host': c['metadata'].get('host'), 'chains': c['chains'],
                             'rule': c['rule']} for c in
                            (api(controller, 'GET', '/connections')['connections'] or [])
                            if c['metadata'].get('host') == host]
                return {'host': host, 'http': response.status,
                        'body': response.read(128).decode(errors='replace').strip() if read_body else '',
                        'connections': evidence}
    except (OSError, http.client.HTTPException) as error:
        return {'host': host, 'blocked': True, 'error': type(error).__name__,
                'connections': evidence}


def verify_managed_udp_rejection(port, controller):
    before = api(controller, 'GET', '/rules')['rules'][0]['extra']['hitCount']
    with socket.create_connection(('127.0.0.1', port), timeout=5) as control:
        control.sendall(b'\x05\x01\x00')
        assert control.recv(2) == b'\x05\x00'
        control.sendall(b'\x05\x03\x00\x01' + b'\x00' * 6)
        reply = control.recv(64)
        assert reply[:4] == b'\x05\x00\x00\x01'
        relay = ('127.0.0.1', struct.unpack('!H', reply[8:10])[0])
        # Use separate UDP sessions: one session can cache its initial REJECT
        # outbound, so two datagrams do not imply two route evaluations.
        for offset, (host, destination_port) in enumerate(
                [('claude.ai', 3478), ('api.stripe.com', 53)], 1):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                encoded = host.encode()
                packet = b'\x00\x00\x00\x03' + bytes([len(encoded)]) + encoded
                udp.sendto(packet + struct.pack('!H', destination_port) + b'ceg-probe', relay)
                for _ in range(30):
                    rule = api(controller, 'GET', '/rules')['rules'][0]
                    if rule['extra']['hitCount'] >= before + offset:
                        assert rule['proxy'] == 'REJECT'
                        break
                    time.sleep(0.05)
                else:
                    raise AssertionError('Managed UDP did not hit the terminal rejection')
    return {'ports': [3478, 53], 'target': 'REJECT', 'verified': True}


def physical_interface():
    # Disabling TUN in this core does not prevent capture by the main core.
    route = subprocess.check_output(['/sbin/route', '-n', 'get', 'default'], text=True)
    for line in route.splitlines():
        if line.strip().startswith('interface:'):
            name = line.split(':', 1)[1].strip()
            if name.startswith('en') and name[2:].isdigit():
                return name
    raise RuntimeError('Cannot isolate test traffic from the active TUN')


def main():
    migration = json.loads((guard.PRIVATE / 'cross-profile-migration.json').read_text())
    folder = Path(migration['backup'])
    base = json.loads((folder / 'tokyo-candidate.json').read_text())
    recognition = guard.routing_recognition()
    base['sniffer'] = recognition['sniffer']
    base['rule-providers'].update(recognition['rule-providers'])
    base['interface-name'] = physical_interface()
    base.update({'allow-lan': False, 'bind-address': '127.0.0.1', 'log-level': 'silent',
                 'tun': {'enable': False}, 'external-controller': ''})
    # Only the isolated test config forces an IP echo service through the Claude
    # group. Production uses the real Claude domains/processes/IP ranges.
    base['rules'].insert(1, 'DOMAIN,api.ipify.org,Claude静态IP')
    results = []
    for failure in (None, 'Claude-Static', 'Claude-Payment-Tokyo'):
        with tempfile.TemporaryDirectory(dir='/tmp', prefix='ceg-') as runtime:
            controller = Path(runtime) / 'core.sock'
            config = copy.deepcopy(base)
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', 0))
                port = reservation.getsockname()[1]
            config['mixed-port'] = port
            if failure:
                next(p for p in config['proxies'] if p['name'] == failure)['port'] = 1
            config_file = Path(runtime) / 'isolated.json'
            guard.write_private(config_file, config)
            core = subprocess.Popen([str(guard.CORE), '-d', runtime, '-f', str(config_file),
                                     '-ext-ctl-unix', str(controller)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    if core.poll() is not None:
                        raise RuntimeError('Isolated test core exited')
                    try:
                        api(controller, 'GET', '/version')
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError('Isolated test core did not start')
                choices = ['Tokyo-Reality'] if failure else ['Tokyo-Reality', 'Tokyo-Webshare']
                for ordinary in choices:
                    api(controller, 'PUT', '/proxies/PROXY', {'name': ordinary})
                    udp = verify_managed_udp_rejection(port, controller) if not failure else None
                    tasks = [('api.ipify.org', '/', True), ('www.anthropic.com', '/', False),
                             ('claude.ai', '/', False), ('js.stripe.com', '/v3/', False),
                             ('pay.google.com', '/gp/p/js/pay.js', False),
                             # These documentation addresses require recovery of the TLS hostname.
                             ('accounts.google.com', '/AccountChooser', False, '[2001:db8::1]'),
                             ('checkip.amazonaws.com', '/', True),
                             ('myaccount.google.com', '/', False, '[2001:db8::2]')]
                    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                        probes = list(pool.map(lambda args: request(port, controller, *args), tasks))
                    record = {'ordinary': ordinary, 'failed_node': failure,
                              'managed_udp': udp, 'probes': probes}
                    results.append(record)
                    guard.write_private(guard.PRIVATE / 'latest-isolated-results.json', results)
                    print(json.dumps(record, ensure_ascii=False), flush=True)
                    if failure == 'Claude-Static':
                        assert all(p.get('blocked') for p in probes[:3]), 'Claude fell through'
                    else:
                        assert probes[0].get('body') == guard.EXPECTED_IP, 'Static IP changed'
                        assert all('http' in p for p in probes[1:3]), 'Claude TLS failed'
                    if failure == 'Claude-Payment-Tokyo':
                        assert all(p.get('blocked') for p in probes[3:5]), 'Payment fell through'
                    else:
                        assert probes[3].get('http') == 200, 'Stripe script unavailable'
                        assert 'http' in probes[4], 'Google Pay TLS failed'
                    expected_ordinary_ip = guard.PAYMENT_IP if ordinary == 'Tokyo-Reality' else guard.EXPECTED_IP
                    assert probes[6].get('body') == expected_ordinary_ip, 'Ordinary route changed'
                    assert all(200 <= probes[i].get('http', 0) < 400 for i in (5, 7)), 'Google account TLS failed'
                    for probe in probes:
                        for connection in probe['connections']:
                            if probe['host'] in ('api.ipify.org', 'www.anthropic.com', 'claude.ai'):
                                expected = ['Claude-Static', 'Claude静态IP']
                            elif probe['host'] in ('js.stripe.com', 'pay.google.com'):
                                expected = ['Claude-Payment-Tokyo']
                            else:
                                expected = [ordinary, 'PROXY']
                            assert connection['chains'] == expected, 'Unexpected outbound chain'
            finally:
                core.terminate()
                try:
                    core.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    core.kill()
                    core.wait()
    print('Isolated routing, selector changes and both failure cases passed.', flush=True)


if __name__ == '__main__':
    main()
