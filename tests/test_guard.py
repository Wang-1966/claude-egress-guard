import asyncio
import socket
import copy
import importlib.util
import json
from pathlib import Path
import plistlib
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('guard', Path(__file__).parents[1] / 'guard.py')
guard = importlib.util.module_from_spec(spec)
with patch.object(Path, 'home', return_value=Path('/nonexistent/test-home')):
    spec.loader.exec_module(guard)
guard.EXPECTED_IP, guard.PAYMENT_IP, guard.ENTRY, guard.STATIC_PORT = guard.read_policy(
    Path(__file__).parents[1] / 'policy.example.json')


def source():
    return {'proxies': [
        {'name': guard.ENTRY, 'type': 'ss', 'server': 'entry.example',
         'port': 443, 'cipher': 'aes-128-gcm', 'password': 'fixture-entry'},
        {'name': 'Claude-Static', 'type': 'socks5', 'server': guard.EXPECTED_IP,
         'port': guard.STATIC_PORT, 'username': 'fixture-user', 'password': 'fixture-only',
         'dialer-proxy': guard.ENTRY, 'udp': True},
        {'name': 'unrelated', 'type': 'direct'},
    ], 'rules': ['MATCH,DIRECT']}


def installed_rules():
    return {key: {'rules': value} for key, value in guard.build_rules().items()}


def payment_node():
    return {'name': 'Tokyo-Reality', 'type': 'vless', 'server': guard.PAYMENT_IP,
            'port': 443, 'uuid': 'fixture-only', 'tls': True,
            'reality-opts': {'public-key': 'fixture-only', 'short-id': 'fixture'}}


class CoreConfigTests(unittest.TestCase):
    def test_payment_domains_precede_static_default_without_fallback(self):
        config = guard.build_core_config(source(), payment_node())
        self.assertEqual(config['rules'], ['DOMAIN-SUFFIX,stripe.com,guard-payment',
                                          'DOMAIN-SUFFIX,link.com,guard-payment',
                                          'DOMAIN,google.com,guard-payment',
                                          'DOMAIN,www.google.com,guard-payment',
                                          'DOMAIN,pay.google.com,guard-payment',
                                          'DOMAIN,payments.google.com,guard-payment',
                                          'DOMAIN,www.gstatic.com,guard-payment',
                                          'DOMAIN,maps.googleapis.com,guard-payment',
                                          'MATCH,guard-static'])
        self.assertEqual(config['proxy-groups'], [])
        self.assertEqual(config['proxies'][-1]['server'], guard.PAYMENT_IP)
        self.assertFalse(config['proxies'][-1]['udp'])

    def test_payment_unapproved_or_chained_endpoint_rejected(self):
        for key, value in [('server', '192.0.2.10'), ('port', 8443),
                           ('dialer-proxy', 'DIRECT'), ('tls', False),
                           ('skip-cert-verify', True), ('uuid', '')]:
            node = payment_node()
            node[key] = value
            with self.subTest(key=key), self.assertRaises(guard.GuardError):
                guard.build_core_config(source(), node)

    def test_runtime_config_payment_policy_survives_validation(self):
        config = guard.build_core_config(source(), payment_node())
        import tempfile, hashlib
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            raw = json.dumps(config).encode()
            (folder / 'mihomo.json').write_bytes(raw)
            (folder / 'manifest.json').write_text(json.dumps({
                'config_sha256': hashlib.sha256(raw).hexdigest()}))
            with patch.object(guard, 'PRIVATE', folder):
                guard.check_core_config()
                config['rules'].insert(0, 'DOMAIN-SUFFIX,claude.ai,guard-payment')
                (folder / 'mihomo.json').write_text(json.dumps(config))
                with self.assertRaises(guard.GuardError):
                    guard.check_core_config()

    def test_global_routing_is_present_without_japan_entry_in_subscription(self):
        script = guard.render_global_script(source(), payment_node())
        data = {'proxies': [{'name': 'Tokyo-Reality', 'type': 'direct'}],
                'proxy-groups': [{'name': 'PROXY', 'type': 'select',
                                  'proxies': ['Tokyo-Reality', 'DIRECT']}],
                'rules': ['DOMAIN-SUFFIX,claude.ai,PROXY', 'MATCH,PROXY']}
        actual = self.evaluate(script, data)
        self.assertEqual(actual['proxy-groups'][0], data['proxy-groups'][0])
        nodes = {p['name']: p for p in actual['proxies']}
        self.assertEqual(nodes['Claude-Static']['server'], guard.EXPECTED_IP)
        self.assertEqual(nodes['Claude-Static']['dialer-proxy'], guard.ENTRY)
        self.assertIn(guard.ENTRY, nodes)
        fixed = next(g for g in actual['proxy-groups'] if g['name'] == 'Claude静态IP')
        self.assertEqual(fixed, {'name': 'Claude静态IP', 'type': 'select',
                                 'proxies': ['Claude-Static']})
        for domain in guard.CLAUDE_DOMAINS:
            matches = [r for r in actual['rules'] if r.startswith('DOMAIN-SUFFIX,' + domain + ',')]
            self.assertEqual(matches[0], 'DOMAIN-SUFFIX,%s,Claude静态IP' % domain)
        self.assertEqual(actual['rules'][-2:], data['rules'])
        self.assertLess(actual['rules'].index('DOMAIN-SUFFIX,stripe.com,Claude-Payment-Tokyo'),
                        actual['rules'].index('PROCESS-NAME,Claude,Claude静态IP'))

    def evaluate(self, script, data):
        js = script + '\nprocess.stdout.write(JSON.stringify(main(' + json.dumps(data) + ')));'
        result = subprocess.run(['node', '-e', js], capture_output=True, text=True, check=True)
        return json.loads(result.stdout)

    def test_global_routing_is_idempotent_and_preserves_normal_node_selection_order(self):
        data = source()
        # A real subscription does not contain the old generated static node.
        data['proxies'] = [data['proxies'][0]]
        data['proxy-groups'] = [{'name': '🔰 选择节点', 'type': 'select',
                                 'proxies': [guard.ENTRY, 'DIRECT']}]
        script = guard.render_global_script(source(), payment_node())
        once = self.evaluate(script, data)
        self.assertEqual(once['proxy-groups'][0]['proxies'][:2], [guard.ENTRY, 'DIRECT'])
        self.assertEqual(self.evaluate(script, once), once)
        self.assertEqual(data['proxy-groups'][0]['proxies'], [guard.ENTRY, 'DIRECT'])

    def test_global_subscription_entry_rotation_is_retained_without_following_selector(self):
        data = source()
        data['proxies'] = [dict(data['proxies'][0], password='rotated-fixture')]
        actual = self.evaluate(guard.render_global_script(source(), payment_node()), data)
        nodes = {p['name']: p for p in actual['proxies']}
        self.assertEqual(nodes[guard.ENTRY]['password'], 'rotated-fixture')
        self.assertEqual(nodes['Claude-Static']['dialer-proxy'], guard.ENTRY)
        with self.assertRaises(guard.GuardError):
            guard.render_global_script({'proxies': []}, payment_node())

    def test_global_unsupported_udp_covers_all_managed_ports_and_claude_scopes(self):
        rule = guard.unsupported_udp_rule()
        self.assertTrue(rule.startswith('AND,((NETWORK,UDP),'))
        self.assertTrue(rule.endswith(',REJECT'))
        self.assertNotIn('DST-PORT', rule)
        for matcher in ['PROCESS-NAME,Claude', 'PROCESS-NAME,claude',
                        'DOMAIN-SUFFIX,claude.ai', 'DOMAIN-SUFFIX,stripe.com',
                        'DOMAIN,pay.google.com', 'IP-CIDR6,2607:6bc0::/48']:
            self.assertIn('(' + matcher + ')', rule)
        self.assertNotIn('PROCESS-NAME,Google Chrome', rule)

    def test_global_conflicting_static_group_or_node_never_silently_weakens_protection(self):
        script = guard.render_global_script(source(), payment_node())
        for conflict in [
                {'proxies': [{'name': 'Claude-Static', 'type': 'direct'}]},
                {'proxy-groups': [{'name': 'Claude静态IP', 'type': 'select',
                                    'proxies': ['Claude-Static', 'DIRECT']}]},
                {'proxies': [dict(source()['proxies'][0], **{'dialer-proxy': 'DIRECT'})]},
                {'proxies': [source()['proxies'][0], source()['proxies'][0]]}]:
            with self.subTest(conflict=conflict):
                js = script + '\nmain(' + json.dumps(conflict) + ');'
                result = subprocess.run(['node', '-e', js], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)

    def test_global_payment_recognition_preserves_unrelated_config(self):
        data = {'proxies': [], 'rules': ['MATCH,DIRECT'],
                'rule-providers': {'existing': {'type': 'inline', 'behavior': 'domain',
                                                'payload': ['example.com']}},
                'tun': {'enable': True}, 'mode': 'rule',
                'dns': {'enable': True, 'ipv6': True, 'nameserver': ['192.0.2.53']}}
        script = guard.render_global_script(source(), payment_node())
        script += '\nprocess.stdout.write(JSON.stringify(main(%s)));' % json.dumps(data)
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True)
        actual = json.loads(result.stdout)
        self.assertEqual(actual['tun'], data['tun'])
        self.assertEqual(actual['mode'], data['mode'])
        self.assertEqual(actual['dns'], data['dns'])
        self.assertEqual(actual['rule-providers']['existing'], data['rule-providers']['existing'])
        self.assertEqual(actual['sniffer']['skip-domain'], ['rule-set:Claude-Guard-UnmanagedDomains'])
        self.assertEqual(actual['sniffer']['force-domain'],
                         ['+.' + d for d in (*guard.CLAUDE_DOMAINS, *guard.PAYMENT_DOMAINS)]
                         + list(guard.PAYMENT_HOSTS + guard.ORDINARY_SNI_HOSTS))
        self.assertIn('QUIC', actual['sniffer']['sniff'])
        excluded = actual['rule-providers']['Claude-Guard-UnmanagedDomains']['payload'][0]
        self.assertTrue(excluded.startswith('NOT,((OR,('))
        self.assertIn('(DOMAIN-SUFFIX,claude.ai)', excluded)
        self.assertIn('(DOMAIN-SUFFIX,stripe.com)', excluded)
        self.assertNotIn('example.com', excluded)
        self.assertEqual(actual['rules'][-1], 'MATCH,DIRECT')

    def test_google_payment_scope_is_exact_in_all_routing_layers(self):
        hosts = ('google.com', 'www.google.com', 'pay.google.com',
                 'payments.google.com', 'www.gstatic.com', 'maps.googleapis.com')
        rules = guard.payment_rules('guard-payment')
        recognition = guard.routing_recognition()
        excluded = recognition['rule-providers']['Claude-Guard-UnmanagedDomains']['payload'][0]
        quic = guard.unsupported_udp_rule()
        for host in hosts:
            with self.subTest(host=host):
                self.assertIn('DOMAIN,%s,guard-payment' % host, rules)
                self.assertIn('(DOMAIN,%s)' % host, excluded)
                self.assertIn('(DOMAIN,%s)' % host, quic)
                self.assertIn(host, recognition['sniffer']['force-domain'])
                self.assertNotIn('+.' + host, recognition['sniffer']['force-domain'])
                self.assertNotIn('(DOMAIN-SUFFIX,%s)' % host, excluded)
                self.assertNotIn('(DOMAIN-SUFFIX,%s)' % host, quic)
        for unrelated in ('mail.google.com', 'fonts.gstatic.com',
                          'update.googleapis.com', 'google.com.example.org'):
            self.assertFalse(any(r.split(',')[1] == unrelated for r in rules))
            self.assertNotIn(unrelated, recognition['sniffer']['force-domain'])

    def test_account_sni_keeps_subscription_route_and_udp_policy(self):
        original = ['DOMAIN-KEYWORD,google,ordinary', 'MATCH,DIRECT']
        config = self.evaluate(guard.render_global_script(source(), payment_node()),
                               {'rules': original})
        self.assertEqual(config['rules'][-2:], original)
        excluded = config['rule-providers']['Claude-Guard-UnmanagedDomains']['payload'][0]
        for host in ('accounts.google.com', 'myaccount.google.com'):
            self.assertIn(host, config['sniffer']['force-domain'])
            self.assertIn('(DOMAIN,%s)' % host, excluded)
            self.assertFalse(any(host in r for r in config['rules']))
            self.assertFalse(any(host in r for r in guard.payment_rules('guard-payment')))

    def test_global_payment_recognition_rejects_existing_policy_conflicts(self):
        script = guard.render_global_script(source(), payment_node())
        for conflict in [{'sniffer': {'enable': True}},
                         {'rule-providers': {'Claude-Guard-UnmanagedDomains': {'payload': []}}}]:
            with self.subTest(conflict=conflict):
                js = script + '\nmain(%s);' % json.dumps(dict(proxies=[], rules=[], **conflict))
                result = subprocess.run(['node', '-e', js], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)

    def test_one_route_and_no_controller_or_tun(self):
        result = guard.build_core_config(source())
        self.assertEqual(result['rules'], ['MATCH,guard-static'])
        self.assertEqual(result['proxy-groups'], [])
        self.assertEqual(result['external-controller'], '')
        self.assertFalse(result['allow-lan'])
        self.assertFalse(result['tun']['enable'])
        self.assertEqual(len(result['proxies']), 2)
        self.assertEqual(result['proxies'][1]['dialer-proxy'], 'guard-entry')
        self.assertFalse(result['proxies'][1]['udp'])

    def test_missing_entry_rejects_instead_of_dropping_protection(self):
        data = source()
        del data['proxies'][0]
        with self.assertRaises(guard.GuardError):
            guard.build_core_config(data)

    def test_duplicate_entry_rejected(self):
        data = source()
        data['proxies'].append(copy.deepcopy(data['proxies'][0]))
        with self.assertRaises(guard.GuardError):
            guard.build_core_config(data)

    def test_altered_static_endpoint_and_missing_credentials_rejected(self):
        for key, value in [('server', '192.0.2.1'), ('port', 1080), ('type', 'http'),
                           ('username', ''), ('password', ''), ('dialer-proxy', 'DIRECT')]:
            with self.subTest(key=key):
                data = source()
                data['proxies'][1][key] = value
                with self.assertRaises(guard.GuardError):
                    guard.build_core_config(data)

    def test_additional_entry_dependency_rejected(self):
        data = source()
        data['proxies'][0]['dialer-proxy'] = 'unrelated'
        with self.assertRaises(guard.GuardError):
            guard.build_core_config(data)

    def test_original_config_not_mutated(self):
        data = source()
        before = copy.deepcopy(data)
        guard.build_core_config(data)
        self.assertEqual(data, before)


class FirewallTests(unittest.TestCase):
    def test_correct_rules_pass(self):
        guard.validate_firewall_rules(installed_rules())

    def test_rule_ids_are_stable(self):
        self.assertEqual(guard.build_rules(), guard.build_rules())

    def test_missing_disabled_or_modified_rule_fails(self):
        for edit in ('missing', 'disabled', 'wrong-port', 'extra'):
            actual = installed_rules()
            items = next(iter(actual.values()))['rules']
            if edit == 'missing':
                items.pop()
            elif edit == 'disabled':
                items[0]['isDisabled'] = True
            elif edit == 'wrong-port':
                items[1]['endpointPort'] = '7897'
            else:
                items.append(copy.deepcopy(items[0]))
            with self.subTest(edit=edit), self.assertRaises(guard.GuardError):
                guard.validate_firewall_rules(actual)

    def test_conflicting_chrome_endpoint_allow_rejected(self):
        actual = installed_rules()
        actual['com.google.Chrome:Google LLC'] = {'rules': [{
            'path': '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
            'action': 1, 'endpointAddr': 'example.com', 'endpointPort': '*',
        }]}
        with self.assertRaises(guard.GuardError):
            guard.validate_firewall_rules(actual)

    def test_normal_browser_wildcard_allow_remains_compatible(self):
        actual = installed_rules()
        actual['com.google.Chrome:Google LLC'] = {'rules': [{
            'path': '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
            'action': 1, 'endpointAddr': '*', 'endpointPort': '*',
        }]}
        guard.validate_firewall_rules(actual)

    def test_no_rule_targets_daily_chrome_or_clash(self):
        scopes = guard.rule_scope_paths()
        self.assertNotIn('/Applications/Google Chrome.app/*', scopes)
        self.assertFalse(any('Clash' in item for item in scopes))

    def test_decode_foundation_dictionary_and_rule_without_instantiation(self):
        objects = ['$null',
                   {'NS.keys': [plistlib.UID(2)], 'NS.objects': [plistlib.UID(3)]},
                   'rules', {'NS.objects': [plistlib.UID(4)]},
                   {'path': plistlib.UID(5), 'action': 0, '$class': plistlib.UID(6)},
                   '/example/*', {'$classname': 'Rule', '$classes': ['Rule', 'NSObject']}]
        data = plistlib.dumps({'$objects': objects, '$top': {'root': plistlib.UID(1)}},
                              fmt=plistlib.FMT_BINARY)
        self.assertEqual(guard.decode_archive(data), {'rules': [{'path': '/example/*', 'action': 0}]})

    def test_archive_null_is_none_not_truthy_string(self):
        data = plistlib.dumps({
            '$objects': ['$null', {'isDisabled': plistlib.UID(0)}],
            '$top': {'root': plistlib.UID(1)},
        }, fmt=plistlib.FMT_BINARY)
        self.assertEqual(guard.decode_archive(data), {'isDisabled': None})


class LaunchTests(unittest.TestCase):
    def test_env_overrides_upper_and_lowercase_and_clears_bypass(self):
        with patch.dict(guard.os.environ, {'https_proxy': 'http://other', 'NO_PROXY': '*'}):
            env = guard.proxy_environment()
        self.assertEqual(env['HTTPS_PROXY'], guard.PROXY)
        self.assertEqual(env['https_proxy'], guard.PROXY)
        self.assertEqual(env['NO_PROXY'], '')
        self.assertEqual(env['no_proxy'], '')

    def test_browser_preserves_chromium_sandbox_and_uses_private_profile(self):
        args = guard.browser_args()
        self.assertNotIn('--no-sandbox', args)
        self.assertIn('--proxy-server=' + guard.PROXY, args)
        self.assertIn('--user-data-dir=' + str(guard.PROFILE), args)
        self.assertIn('--disable-quic', args)
        self.assertIn('--force-webrtc-ip-handling-policy=disable_non_proxied_udp', args)

    def test_non_web_url_not_forwarded_to_other_app(self):
        with self.assertRaises(guard.GuardError):
            guard.browser_args(url='file:///etc/passwd')

    def test_unready_firewall_prevents_exec(self):
        with patch.object(guard, 'firewall_ready', side_effect=guard.GuardError('not ready')):
            with patch.object(guard.os, 'execvpe') as execute:
                with self.assertRaises(guard.GuardError):
                    guard.launch('browser', [])
                execute.assert_not_called()

    def test_probe_uses_verified_https_tunnel_only(self):
        with patch.object(guard.http.client, 'HTTPSConnection') as connection:
            client = connection.return_value
            response = client.getresponse.return_value
            response.status = 200
            response.read.return_value = guard.EXPECTED_IP.encode()
            self.assertEqual(guard.probe_exit(), guard.EXPECTED_IP)
            self.assertEqual(connection.call_args.args, ('127.0.0.1', guard.PORT))
            self.assertTrue(connection.call_args.kwargs['context'].check_hostname)
            client.set_tunnel.assert_called_once_with('api.ipify.org', 443)
            client.close.assert_called_once()

    def test_only_unavailable_probe_can_use_backup(self):
        with patch.object(guard, 'read_exit', side_effect=[TimeoutError(), guard.EXPECTED_IP]) as read:
            self.assertEqual(guard.probe_exit(12345), guard.EXPECTED_IP)
            self.assertEqual([c.args for c in read.call_args_list],
                             [('api.ipify.org', 12345), ('checkip.amazonaws.com', 12345)])
        with patch.object(guard, 'read_exit', side_effect=['192.0.2.1', guard.EXPECTED_IP]) as read:
            with self.assertRaises(guard.ExitMismatch):
                guard.probe_exit()
            self.assertEqual(read.call_count, 1)
        with patch.object(guard, 'read_exit', side_effect=[ValueError(), OSError()]):
            with self.assertRaises(guard.ProbeUnavailable):
                guard.probe_exit()


class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_gate_drops_live_connections_and_blocks_new_ones_until_reverified(self):
        async def echo(reader, writer):
            try:
                while data := await reader.read(32):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()

        gate = guard.ClientGate()
        async with await asyncio.start_server(echo, '127.0.0.1', 0) as upstream, \
                await asyncio.start_server(gate.connect, '127.0.0.1', 0) as server:
            address = server.sockets[0].getsockname()
            port = upstream.sockets[0].getsockname()[1]
            child = unittest.mock.Mock()
            child.poll.return_value = None
            for ready in (False, True, False, True):
                if ready:
                    gate.allow(child, port)
                reader, writer = await asyncio.open_connection(*address)
                if ready:
                    writer.write(b'ping')
                    self.assertEqual(await asyncio.wait_for(reader.read(4), 1), b'ping')
                    gate.block()
                self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
                writer.close()
                await writer.wait_closed()

    async def test_supervisor_recovers_in_place_and_stays_stopped_on_request(self):
        stop = asyncio.Event()
        gate = guard.ClientGate()
        events = []
        child = unittest.mock.Mock()
        child.poll.return_value = None
        def record(state, **kw):
            events.append((state, gate.valid()))
            if events.count(('ready', True)) == 2:
                stop.set()
        with patch.object(guard, 'state_write', side_effect=record), \
                patch.object(guard, 'firewall_ready'), \
                patch.object(guard, 'verified_config', return_value={'proxies': []}), \
                patch.object(guard, 'private_core', return_value=(child, 12345)), \
                patch.object(guard, 'stop_core'), patch.object(guard, 'CHECK_INTERVAL', .01), \
                patch.object(guard, 'RETRY_DELAYS', (.01,)), \
                patch.object(guard, 'probe_exit', side_effect=[guard.EXPECTED_IP,
                    guard.ExitMismatch('wrong'), guard.ProbeUnavailable('offline'), guard.EXPECTED_IP]):
            await asyncio.wait_for(guard.supervise(stop, gate, 0), 2)
        self.assertEqual(events, [('ready', True), ('blocked', False), ('blocked', False),
                                  ('ready', True), ('stopped', False)])

    async def test_existing_listener_is_not_reused(self):
        stop = asyncio.Event()
        def record(state, **fields):
            if state == 'blocked':
                self.assertEqual(fields['reason'], '入口端口异常')
                stop.set()
        with socket.socket() as listener, patch.object(guard, 'state_write', side_effect=record), \
                patch.object(guard, 'private_core') as start:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            await asyncio.wait_for(guard.supervise(stop, guard.ClientGate(), listener.getsockname()[1]), 1)
            start.assert_not_called()


if __name__ == '__main__':
    unittest.main()
