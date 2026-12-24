#!/usr/bin/python3
"""Local Claude launcher. Never substitutes a direct connection for a proxy."""
import argparse
import asyncio
import http.client
import ssl
import tempfile
import copy
import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import signal
import socket
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent
STATE = Path.home() / 'Library/Application Support/Claude Egress Guard'
PRIVATE = STATE / 'private'
CORE = STATE / 'bin/mihomo'
PORT = 17893
PAYMENT_DOMAINS = ('stripe.com', 'link.com')
# Google shares these hosts with other services. Match only the approved hosts,
# never a Google-wide suffix; HTTPS paths are not visible to this router.
PAYMENT_HOSTS = ('google.com', 'www.google.com', 'pay.google.com',
                 'payments.google.com', 'www.gstatic.com', 'maps.googleapis.com')
# Recover these hostnames on IP-only connections, but keep the subscription's route.
ORDINARY_SNI_HOSTS = ('accounts.google.com', 'myaccount.google.com')
CLAUDE_DOMAINS = ('claude.ai', 'claude.com', 'anthropic.com', 'claudeusercontent.com')
CLAUDE_PROCESSES = ('Claude', 'Claude Helper', 'Claude Helper (GPU)',
                    'Claude Helper (Plugin)', 'Claude Helper (Renderer)',
                    'claude', 'Claude Code', 'Claude Code Helper')
CLAUDE_IP_RANGES = (('IP-CIDR', '160.79.104.0/21'), ('IP-CIDR6', '2607:6bc0::/48'))
VERGE = Path.home() / 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev'
CHROME = Path.home() / 'Applications/Claude Guard Chrome.app'
CHROME_BIN = CHROME / 'Contents/MacOS/Google Chrome'
PROFILE = STATE / 'chrome-profile'
DESKTOP = Path('/Applications/Claude.app')
CLI_DIR = Path.home() / '.local/share/claude/versions'
LULU = Path('/Library/Objective-See/LuLu')
PROXY = 'http://127.0.0.1:%d' % PORT


class GuardError(Exception):
    pass


def read_policy(path):
    try:
        data = json.loads(path.read_text())
        expected = str(ipaddress.IPv4Address(data['expected_ip']))
        payment = str(ipaddress.IPv4Address(data['payment_ip']))
        entry, port = data['entry'], data['static_port']
        if not isinstance(entry, str) or not entry.strip() or type(port) != int or not 0 < port < 65536:
            raise ValueError()
        return expected, payment, entry, port
    except (KeyError, TypeError, ValueError, OSError):
        raise GuardError('请检查 private/policy.json，缺少有效的本机出口策略。') from None


POLICY_PATH = PRIVATE / 'policy.json'
EXPECTED_IP, PAYMENT_IP, ENTRY, STATIC_PORT = (read_policy(POLICY_PATH) if POLICY_PATH.exists()
                                              else (None, None, None, None))


def run(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, **kwargs)


def write_private(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + '.tmp')
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def payment_matchers():
    return (['DOMAIN-SUFFIX,' + domain for domain in PAYMENT_DOMAINS]
            + ['DOMAIN,' + host for host in PAYMENT_HOSTS])


def payment_rules(target):
    return [matcher + ',' + target for matcher in payment_matchers()]


def managed_matchers():
    return ['DOMAIN-SUFFIX,' + domain for domain in CLAUDE_DOMAINS] + payment_matchers()


def routing_recognition():
    # Recover the hostname for TUN IPv6 targets: the static SOCKS endpoint can
    # connect to Claude by hostname/IPv4 but fails with an IPv6 destination.
    # Ignore all other SNI results to preserve unrelated sites' existing routes.
    provider = 'Claude-Guard-UnmanagedDomains'
    recognized = managed_matchers() + ['DOMAIN,' + host for host in ORDINARY_SNI_HOSTS]
    domains = ','.join('(%s)' % matcher for matcher in recognized)
    force_domains = ['+.' + domain for domain in CLAUDE_DOMAINS + PAYMENT_DOMAINS]
    force_domains.extend(PAYMENT_HOSTS + ORDINARY_SNI_HOSTS)
    return {
        'sniffer': {
            'enable': True, 'parse-pure-ip': True, 'force-dns-mapping': False,
            'override-destination': True,
            'force-domain': force_domains,
            'sniff': {'TLS': {'ports': [443]}, 'HTTP': {'ports': [80]},
                      'QUIC': {'ports': [443]}},
            'skip-domain': ['rule-set:' + provider],
        },
        'rule-providers': {provider: {
            'type': 'inline', 'behavior': 'classical',
            'payload': ['NOT,((OR,(%s)))' % domains],
        }},
    }


def claude_rules(target):
    return (['PROCESS-NAME,%s,%s' % (name, target) for name in CLAUDE_PROCESSES]
            + ['DOMAIN-SUFFIX,%s,%s' % (domain, target) for domain in CLAUDE_DOMAINS]
            + ['%s,%s,%s,no-resolve' % (kind, network, target)
               for kind, network in CLAUDE_IP_RANGES])


def unsupported_udp_rule():
    # A TCP-only outbound may be skipped for UDP. Reject every managed UDP port
    # before routing so it cannot fall through to the ordinary selected node.
    matches = ['(%s)' % matcher for matcher in managed_matchers()]
    matches += ['(PROCESS-NAME,%s)' % name for name in CLAUDE_PROCESSES]
    matches += ['(%s,%s)' % item for item in CLAUDE_IP_RANGES]
    return 'AND,((NETWORK,UDP),(OR,(%s))),REJECT' % ','.join(matches)


def payment_proxy(node, name='guard-payment'):
    if (node.get('type') != 'vless' or node.get('server') != PAYMENT_IP
            or node.get('port') != 443 or not node.get('uuid')
            or node.get('tls') is not True or not node.get('reality-opts', {}).get('public-key')
            or node.get('dialer-proxy') or node.get('skip-cert-verify')):
        raise GuardError('支付节点与已批准的东京自建线路不符，拒绝加载。')
    result = copy.deepcopy(node)
    result.update({'name': name, 'udp': False})
    return result


def render_global_script(source, node):
    """Render one policy for every subscription, using the approved static chain."""
    approved = build_core_config(source, node)
    entry, static, _ = approved['proxies']
    entry = dict(entry, name=ENTRY)
    # Keep the existing general selector's static option from being silently
    # skipped for UDP. Managed UDP is rejected explicitly by the first rule.
    static = dict(static, name='Claude-Static', udp=True, **{'dialer-proxy': ENTRY})
    payment = payment_proxy(node, name='Claude-Payment-Tokyo')
    rules = ([unsupported_udp_rule()] + payment_rules(payment['name'])
             + claude_rules('Claude静态IP'))
    script = '''
// Claude Guard: subscription-independent static chain and scoped payment routes.
function main(config) {
  const entry = APPROVED_ENTRY;
  const staticNode = APPROVED_STATIC;
  const payment = APPROVED_PAYMENT;
  const rules = MANAGED_RULES;
  const recognition = MANAGED_RECOGNITION;
  const proxies = config.proxies || (config.proxies = []);
  const groups = config["proxy-groups"] || (config["proxy-groups"] = []);
  const fixedGroup = {name: "Claude静态IP", type: "select", proxies: ["Claude-Static"]};

  function same(a, b) {
    if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return a === b;
    if (Array.isArray(a) !== Array.isArray(b)) return false;
    const keys = Object.keys(a).sort();
    return keys.length === Object.keys(b).length &&
      keys.every(key => Object.prototype.hasOwnProperty.call(b, key) && same(a[key], b[key]));
  }

  function installNode(node) {
    const existing = proxies.filter(p => p.name === node.name);
    if (groups.some(g => g.name === node.name) || existing.length > 1 ||
        (existing.length && !same(existing[0], node))) {
      throw new Error("Reserved Claude Guard node conflicts with subscription: " + node.name);
    }
    if (!existing.length) proxies.push(node);
  }

  // The named airport entry may rotate its credentials on subscription updates.
  // Keep that subscription's entry when present; never follow another selector.
  const entries = proxies.filter(p => p.name === entry.name);
  if (entries.length > 1 || (entries.length && (entries[0]["dialer-proxy"] ||
      entries[0].type !== entry.type || !entries[0].server || !entries[0].port ||
      !entries[0].password))) {
    throw new Error("Japan entry is ambiguous or contains an additional proxy dependency");
  }
  if (!entries.length) installNode(entry);
  installNode(staticNode);
  installNode(payment);

  const fixed = groups.filter(g => g.name === fixedGroup.name);
  if (proxies.some(p => p.name === fixedGroup.name) || fixed.length > 1 ||
      (fixed.length && !same(fixed[0], fixedGroup))) {
    throw new Error("Claude static group must contain exactly the approved static node");
  }
  if (!fixed.length) groups.push(fixedGroup);
  // Retain the existing manual static-node option without changing the default.
  const ordinary = groups.find(g => g.name.includes("选择节点"));
  if (ordinary && Array.isArray(ordinary.proxies) && !ordinary.proxies.includes(staticNode.name)) {
    ordinary.proxies.push(staticNode.name);
  }

  if (config.sniffer && config.sniffer.enable &&
      !same(config.sniffer, recognition.sniffer)) {
    throw new Error("Existing enabled sniffer requires review before Claude Guard recognition");
  }
  const providers = config["rule-providers"] || (config["rule-providers"] = {});
  for (const [name, provider] of Object.entries(recognition["rule-providers"])) {
    if (providers[name] && !same(providers[name], provider)) {
      throw new Error("Reserved Claude Guard recognition provider conflicts with configuration");
    }
    providers[name] = provider;
  }
  config.sniffer = recognition.sniffer;
  config.rules = rules.concat((config.rules || []).filter(r => !rules.includes(r)));
  return config;
}
'''
    replacements = {'APPROVED_ENTRY': entry, 'APPROVED_STATIC': static,
                    'APPROVED_PAYMENT': payment, 'MANAGED_RULES': rules,
                    'MANAGED_RECOGNITION': routing_recognition()}
    for token, value in replacements.items():
        script = script.replace(token, json.dumps(value, ensure_ascii=False))
    return script


def build_core_config(source, payment=None):
    if EXPECTED_IP is None:
        raise GuardError('尚未配置 private/policy.json，拒绝启动。')
    proxies = source.get('proxies', [])
    entries = [p for p in proxies if p.get('name') == ENTRY]
    exits = [p for p in proxies if p.get('name') == 'Claude-Static']
    if len(entries) != 1 or len(exits) != 1:
        raise GuardError('缺少唯一的日本入口或 Claude-Static；拒绝生成配置。')
    entry, static = copy.deepcopy(entries[0]), copy.deepcopy(exits[0])
    if entry.get('dialer-proxy'):
        raise GuardError('入口存在额外代理依赖，需要重新审核，拒绝自动展开。')
    if (static.get('type') != 'socks5' or static.get('server') != EXPECTED_IP
            or static.get('port') != STATIC_PORT or static.get('dialer-proxy') != ENTRY
            or not static.get('username') or not static.get('password')):
        raise GuardError('现有静态节点与审核过的出口不一致；拒绝启动。')
    entry['name'] = 'guard-entry'
    static.update({'name': 'guard-static', 'dialer-proxy': 'guard-entry', 'udp': False})
    config = {
        'mixed-port': PORT, 'allow-lan': False, 'bind-address': '127.0.0.1',
        'mode': 'rule', 'log-level': 'silent', 'ipv6': False,
        'external-controller': '', 'tun': {'enable': False},
        'profile': {'store-selected': False},
        'proxies': [entry, static], 'proxy-groups': [],
        'rules': ['MATCH,guard-static'],
    }
    if payment is not None:
        config['proxies'].append(payment_proxy(payment))
        config['rules'] = payment_rules('guard-payment') + config['rules']
    return config


def rule_scope_paths():
    return [str(CHROME) + '/*', str(DESKTOP) + '/*', str(CLI_DIR) + '/*']


def build_rules():
    rules = {}
    namespace = uuid.UUID('b35bd329-4238-4490-bc1e-03d4b0fe984e')
    for path in rule_scope_paths():
        items = []
        for label, endpoint, port, action, regex in (
            ('deny', '.*', '*', 0, 1),
            ('allow', '127.0.0.1', str(PORT), 1, 0),
        ):
            items.append({
                'key': path, 'uuid': str(uuid.uuid5(namespace, path + label)),
                'path': path, 'name': 'Claude Guard ' + label,
                'endpointAddr': endpoint, 'endpointPort': port,
                'isEndpointAddrRegex': regex, 'type': 3, 'scope': 1,
                'action': action, 'isDisabled': False,
            })
        rules[path] = items
    return rules


def decode_archive(data):
    """Read plist objects as data only. No Objective-C class instantiation."""
    archive = plistlib.loads(data)
    objects = archive['$objects']

    def decode(value, depth=0):
        if depth > 48:
            raise GuardError('防火墙规则存档嵌套异常。')
        if isinstance(value, plistlib.UID):
            if value.data == 0:
                return None
            return decode(objects[value.data], depth + 1)
        if isinstance(value, list):
            return [decode(v, depth + 1) for v in value]
        if not isinstance(value, dict):
            return value
        if 'NS.keys' in value and 'NS.objects' in value:
            return dict(zip(decode(value['NS.keys'], depth + 1),
                            decode(value['NS.objects'], depth + 1)))
        if 'NS.objects' in value:
            return decode(value['NS.objects'], depth + 1)
        if 'NS.intval' in value:
            return value['NS.intval']
        if 'NS.boolval' in value:
            return value['NS.boolval']
        return {k: decode(v, depth + 1) for k, v in value.items() if k != '$class'}

    return decode(archive['$top']['root'])


def validate_firewall_rules(actual):
    expected = build_rules()
    compare = ('path', 'endpointAddr', 'endpointPort', 'action',
               'isEndpointAddrRegex', 'scope', 'type')
    for path, required in expected.items():
        installed = actual.get(path, {}).get('rules', [])
        # Extra rules in these directories can weaken an otherwise correct pair.
        active = [r for r in installed if not r.get('isDisabled', False)]
        if len(active) != len(required):
            raise GuardError('保护规则未安装完整，或存在额外规则：' + path)
        for want in required:
            if not any(all(got.get(k) == want[k] for k in compare) for got in active):
                raise GuardError('保护规则与预期不符：' + path)
    # A matching app/global endpoint allow can take precedence over a directory block.
    for key, group in actual.items():
        if key in expected:
            continue
        for rule in group.get('rules', []):
            if rule.get('isDisabled', False) or rule.get('action') != 1:
                continue
            path = rule.get('path', '')
            protected = path == '*' or any(path.startswith(p[:-1]) for p in expected)
            # Signed app keys cover other executable paths carrying the same identity.
            chrome_or_claude = any(s in str(key).lower() for s in ('chrome', 'claude'))
            if (protected or chrome_or_claude) and (
                    rule.get('endpointAddr') != '*' or rule.get('endpointPort') != '*'):
                raise GuardError('存在可能覆盖保护的特定目标放行规则，请先审核：' + str(key))


def firewall_ready():
    prefs_path = LULU / 'preferences.plist'
    if not prefs_path.exists():
        raise GuardError('LuLu 尚未启用；暂不允许启动受保护客户端。')
    prefs = plistlib.loads(prefs_path.read_bytes())
    if prefs.get('currentProfile'):
        raise GuardError('LuLu 使用了其他配置档，需要重新审核该配置档。')
    for key in ('disabled', 'allowLocalHost', 'allowDNS', 'useAllowList'):
        if prefs.get(key, False):
            raise GuardError('LuLu 设置 %s 会绕过保护规则，请关闭。' % key)
    listing = run(['/usr/bin/systemextensionsctl', 'list'], capture_output=True,
                  text=True, timeout=5).stdout
    if not any('com.objective-see.lulu.extension' in line
               and '[activated enabled]' in line for line in listing.splitlines()):
        raise GuardError('LuLu 系统扩展尚未激活。')
    actual = decode_archive((LULU / 'rules.plist').read_bytes())
    validate_firewall_rules(actual)


PROBE_HOSTS = ('api.ipify.org', 'checkip.amazonaws.com')
CHECK_INTERVAL = 5
STALE_AFTER = 25
RETRY_DELAYS = (3, 5, 10, 20, 30)


class ExitMismatch(GuardError):
    pass


class ProbeUnavailable(GuardError):
    pass


def log_event(event, **fields):
    # Only structured codes and known hostnames: no URLs, config, or command output.
    print(datetime.datetime.now().astimezone().isoformat(timespec='seconds'), event,
          ' '.join('%s=%s' % item for item in fields.items()), file=sys.stderr, flush=True)


def error_code(exc):
    code = getattr(exc, 'errno', None) or getattr(exc, 'returncode', None)
    return type(exc).__name__ + (':%s' % code if code is not None else '')


def read_exit(host, port):
    # CONNECT to loopback only. No environment proxies, redirects or direct retry.
    conn = http.client.HTTPSConnection('127.0.0.1', port, timeout=4,
                                       context=ssl.create_default_context())
    conn.set_tunnel(host, 443)
    try:
        conn.request('GET', '/', headers={'Host': host, 'Connection': 'close'})
        response = conn.getresponse()
        if response.status != 200:
            raise OSError(response.status, 'probe HTTP status')
        return str(ipaddress.ip_address(response.read(65).decode('ascii').strip()))
    finally:
        conn.close()


def probe_exit(port=PORT):
    for host in PROBE_HOSTS:
        try:
            value = read_exit(host, port)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            log_event('probe_failed', host=host, error=error_code(exc))
            continue
        if value != EXPECTED_IP:
            log_event('wrong_exit', host=host)
            raise ExitMismatch('出口 IP 不匹配')
        return value
    raise ProbeUnavailable('两个检测站均无法验证出口')


def state_read():
    try:
        return json.loads((STATE / 'status.json').read_text())
    except (OSError, ValueError):
        return {'state': 'stopped'}


def state_write(state, **fields):
    write_private(STATE / 'status.json', {
        'state': state, 'updated_at': time.time(), **fields,
    })


def proxy_environment():
    env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
    for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY',
                 'http_proxy', 'https_proxy', 'all_proxy'):
        env[name] = PROXY
    env['NO_PROXY'] = ''
    env['no_proxy'] = ''
    return env


def browser_args(headless=False, url='https://claude.ai/'):
    if not url.startswith(('https://', 'http://')):
        raise GuardError('只允许 HTTP 或 HTTPS 网页地址。')
    args = [str(CHROME_BIN), '--user-data-dir=' + str(PROFILE),
            '--proxy-server=' + PROXY, '--no-first-run', '--no-default-browser-check',
            '--disable-quic', '--disable-extensions', '--disable-background-mode',
            '--force-webrtc-ip-handling-policy=disable_non_proxied_udp']
    if headless:
        args += ['--headless=new', '--dump-dom']
    else:
        args += ['--new-window']
    return args + [url]


def check_core_config():
    path = PRIVATE / 'mihomo.json'
    config = json.loads(path.read_text())
    nodes = {p['name']: p for p in config['proxies']}
    expected = build_core_config({'proxies': [
        dict(nodes['guard-entry'], name=ENTRY),
        dict(nodes['guard-static'], name='Claude-Static', **{'dialer-proxy': ENTRY}),
    ]}, payment=nodes.get('guard-payment'))
    if config != expected:
        raise GuardError('专用代理配置已更改，拒绝启动。')
    manifest = json.loads((PRIVATE / 'manifest.json').read_text())
    if hashlib.sha256(path.read_bytes()).hexdigest() != manifest['config_sha256']:
        raise GuardError('专用代理配置校验失败，需要重新审核。')
    return path


def ensure_ready():
    firewall_ready()
    check_core_config()
    current = state_read()
    if current.get('state') != 'ready' or time.time() - current.get('updated_at', 0) > 25:
        raise GuardError('专用代理尚未通过检查，或看门狗已停止。')
    probe_exit()


def prepare():
    import yaml
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(STATE, 0o700)
    PRIVATE.mkdir(exist_ok=True, mode=0o700)
    try:
        source = yaml.safe_load((VERGE / 'clash-verge.yaml').read_text())
    except yaml.YAMLError:
        raise GuardError('现有 Clash 配置无法解析；未修改现有配置。') from None
    payment_file = PRIVATE / 'payment-node.json'
    payment = json.loads(payment_file.read_text()) if payment_file.exists() else None
    config = build_core_config(source, payment=payment)
    write_private(PRIVATE / 'mihomo.json', config)
    CORE.parent.mkdir(exist_ok=True)
    if not CORE.exists():
        run(['/bin/cp', '/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo', CORE])
    run([CORE, '-t', '-d', PRIVATE, '-f', PRIVATE / 'mihomo.json'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not CHROME.exists():
        CHROME.parent.mkdir(exist_ok=True)
        run(['/bin/cp', '-cR', '/Applications/Google Chrome.app', CHROME])
    run(['/usr/bin/codesign', '--verify', '--deep', '--strict', CHROME],
        capture_output=True)
    PROFILE.mkdir(exist_ok=True, mode=0o700)
    prefs_file = PROFILE / 'Default/Preferences'
    # Do not rewrite a live Chrome profile.
    if (PROFILE / 'SingletonLock').exists() or (PROFILE / 'SingletonLock').is_symlink():
        raise GuardError('请先关闭 Claude 专用 Chrome，再执行准备。')
    prefs = json.loads(prefs_file.read_text()) if prefs_file.exists() else {}
    prefs.setdefault('webrtc', {})['ip_handling_policy'] = 'disable_non_proxied_udp'
    prefs.setdefault('background_mode', {})['enabled'] = False
    write_private(prefs_file, prefs)
    write_private(STATE / 'lulu-rules.json', build_rules())
    # Pin the isolated core/config for subsequent launch checks.
    write_private(PRIVATE / 'manifest.json', {
        'core_sha256': hashlib.sha256(CORE.read_bytes()).hexdigest(),
        'config_sha256': hashlib.sha256((PRIVATE / 'mihomo.json').read_bytes()).hexdigest(),
    })
    print('已准备专用 Chrome、独立代理配置和 LuLu 规则。尚未启用保护。')


class ClientGate:
    """Only the verified generation may forward connections from the LuLu port."""
    def __init__(self):
        self.core = None
        self.port = None
        self.verified = 0
        self.clients = set()

    def allow(self, core, port):
        self.core, self.port = core, port
        self.verified = time.time()

    def valid(self):
        return (self.core is not None and self.core.poll() is None
                and 0 <= time.time() - self.verified < STALE_AFTER)

    def block(self):
        self.core = None
        for task in list(self.clients):
            task.cancel()

    @staticmethod
    async def pipe(reader, writer):
        while True:
            data = await reader.read(65536)
            if not data:
                writer.write_eof()
                return
            writer.write(data)
            await writer.drain()

    async def connect(self, reader, writer):
        if not self.valid():
            writer.close()
            return
        task = asyncio.current_task()
        self.clients.add(task)
        upstream = None
        pipes = []
        try:
            response, upstream = await asyncio.open_connection('127.0.0.1', self.port)
            if not self.valid():
                return
            pipes = [asyncio.create_task(self.pipe(reader, upstream)),
                     asyncio.create_task(self.pipe(response, writer))]
            await asyncio.gather(*pipes)
        except OSError:
            pass
        finally:
            for pipe in pipes:
                pipe.cancel()
            self.clients.discard(task)
            for stream in (upstream, writer):
                if stream:
                    stream.close()


async def stop_core(core):
    if core and core.poll() is None:
        core.terminate()
        try:
            await asyncio.to_thread(core.wait, timeout=3)
        except subprocess.TimeoutExpired:
            core.kill()
            await asyncio.to_thread(core.wait)


async def private_core(config):
    # The public port stays closed to clients until this exact child is verified.
    manifest = json.loads((PRIVATE / 'manifest.json').read_text())
    if hashlib.sha256(CORE.read_bytes()).hexdigest() != manifest['core_sha256']:
        raise GuardError('专用代理程序校验失败')
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    with tempfile.TemporaryDirectory(dir=PRIVATE, prefix='runtime-') as folder:
        path = Path(folder) / 'runtime.json'
        write_private(path, dict(config, **{'mixed-port': port}))
        child = subprocess.Popen([str(CORE), '-d', str(PRIVATE), '-f', str(path)],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(25):
                await asyncio.sleep(.12)
                if child.poll() is not None:
                    break
                result = await asyncio.to_thread(subprocess.run, [
                    '/usr/sbin/lsof', '-nP', '-a', '-p', str(child.pid),
                    '-iTCP:%d' % port, '-sTCP:LISTEN', '-Fn'],
                    capture_output=True, text=True, timeout=2)
                if result.returncode == 0 and 'n127.0.0.1:%d' % port in result.stdout.splitlines():
                    return child, port
            raise GuardError('专用代理未成功监听')
        except BaseException:
            await stop_core(child)
            raise


async def pause(stop, seconds):
    try:
        await asyncio.wait_for(stop.wait(), seconds)
    except asyncio.TimeoutError:
        pass


def verified_config():
    path = check_core_config()
    data = path.read_bytes()
    manifest = json.loads((PRIVATE / 'manifest.json').read_text())
    if hashlib.sha256(data).hexdigest() != manifest['config_sha256']:
        raise GuardError('配置发生变化')
    return json.loads(data)


async def supervise(stop, gate, public_port):
    server = core = None
    failures = 0
    try:
        while not stop.is_set():
            stage = '入口端口'
            try:
                if server is None:
                    server = await asyncio.start_server(gate.connect, '127.0.0.1', public_port,
                                                        reuse_address=True)
                stage = '防火墙'
                await asyncio.to_thread(firewall_ready)
                stage = '配置校验'
                config = verified_config()
                stage = '专用代理'
                if core is None:
                    core, port = await private_core(config)
                    active_config = config
                if core.poll() is not None or config != active_config:
                    raise GuardError('代理退出或配置发生变化')
                stage = '出口验证'
                await asyncio.wait_for(asyncio.to_thread(probe_exit, port), timeout=14)
                if stop.is_set():
                    break
                if gate.core is None:
                    stage = '恢复前复核'
                    await asyncio.to_thread(firewall_ready)
                    if verified_config() != config:
                        raise GuardError('配置发生变化')
                if core.poll() is not None or stop.is_set():
                    raise GuardError('代理已退出')
                payment = any(p['name'] == 'guard-payment' for p in config['proxies'])
                gate.allow(core, port)
                state_write('ready', pid=os.getpid(), core_pid=core.pid, expected_ip=EXPECTED_IP,
                            payment_ip=PAYMENT_IP if payment else None,
                            payment_domains=list(PAYMENT_DOMAINS) if payment else [],
                            payment_hosts=list(PAYMENT_HOSTS) if payment else [])
                if failures:
                    log_event('recovered', attempts=failures)
                failures = 0
                await pause(stop, CHECK_INTERVAL)
            except (GuardError, OSError, ValueError, KeyError, subprocess.SubprocessError,
                    asyncio.TimeoutError) as exc:
                gate.block()
                delay = RETRY_DELAYS[min(failures, len(RETRY_DELAYS)-1)]
                failures += 1
                reason = str(exc) if isinstance(exc, (ExitMismatch, ProbeUnavailable)) else stage + '异常'
                log_event('blocked', stage=stage, error=error_code(exc), retry=delay)
                state_write('blocked', pid=os.getpid(), reason=reason, attempts=failures,
                            retry_at=time.time() + delay)
                await stop_core(core)
                core = None
                await pause(stop, delay)
    finally:
        gate.block()
        if server:
            server.close()
            await server.wait_closed()
        await stop_core(core)
        state_write('stopped')


async def monitor():
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    gate = ClientGate()

    def shutdown():
        gate.block()
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, shutdown)
    state_write('checking', pid=os.getpid())
    worker = asyncio.create_task(supervise(stop, gate, PORT))
    try:
        while not worker.done():
            await asyncio.wait([worker], timeout=.25)
            if gate.core is not None and not gate.valid():
                gate.block()
                log_event('gate_closed', reason='expired_or_core_exited')
        await worker
    finally:
        if not worker.done():
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)


def serve():
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (STATE / 'service.lock').open('w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise GuardError('看门狗已经运行。')
        asyncio.run(monitor())


def start():
    agent = Path.home() / 'Library/LaunchAgents/local.claude.egress-guard.plist'
    definition = {
        'Label': 'local.claude.egress-guard',
        'ProgramArguments': ['/usr/bin/python3', str(ROOT / 'guard.py'), 'serve'],
        'RunAtLoad': True, 'KeepAlive': True, 'ThrottleInterval': 15,
        'StandardOutPath': str(STATE / 'service.log'),
        'StandardErrorPath': str(STATE / 'service.log'),
        'Umask': 0o077,
    }
    agent.parent.mkdir(parents=True, exist_ok=True)
    agent.write_bytes(plistlib.dumps(definition))
    os.chmod(agent, 0o600)
    for logfile in (STATE / 'service.log',):
        logfile.touch(mode=0o600, exist_ok=True)
        os.chmod(logfile, 0o600)
    label = 'gui/%d/local.claude.egress-guard' % os.getuid()
    loaded = subprocess.run(['/bin/launchctl', 'print', label],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if loaded.returncode:
        run(['/bin/launchctl', 'bootstrap', 'gui/%d' % os.getuid(), agent])
    for _ in range(24):
        status = state_read()
        if status.get('state') == 'ready' and 0 <= time.time() - status.get('updated_at', 0) < 20:
            return
        time.sleep(1)
    raise GuardError('代理未就绪；保持阻断。可检查 status 或 service.log。')


def stop_service():
    subprocess.run(['/bin/launchctl', 'bootout',
                    'gui/%d/local.claude.egress-guard' % os.getuid()],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Firewall rules deliberately remain installed when the service stops.
    print('已停止专用代理；防火墙规则保持阻断。')


def launch(kind, args):
    ensure_ready()
    env = proxy_environment()
    if kind == 'browser':
        command = browser_args(url=args[0] if args else 'https://claude.ai/')
    elif kind == 'cli':
        binary = Path.home() / '.local/bin/claude'
        if not binary.resolve().is_relative_to(CLI_DIR):
            raise GuardError('Claude CLI 安装路径已变化，需要更新保护范围。')
        command = [str(binary)] + args
        # OAuth URLs should be opened using the protected browser entry.
        env['BROWSER'] = str(ROOT / 'open-browser')
    else:
        # Avoid forwarding the launch to an already running, unconfigured instance.
        result = subprocess.run(['/usr/bin/pgrep', '-f',
                                 '^/Applications/Claude.app/Contents/MacOS/Claude'],
                                capture_output=True)
        if result.returncode == 0:
            raise GuardError('请先完全退出现有 Claude 桌面端，再从保护入口打开。')
        command = [str(DESKTOP / 'Contents/MacOS/Claude'),
                   '--proxy-server=' + PROXY, '--disable-quic'] + args
    os.execvpe(command[0], command, env)


def main():
    parser = argparse.ArgumentParser(description='Claude 固定出口本地工具')
    parser.add_argument('command', choices=['prepare', 'serve', 'start', 'stop', 'status', 'browser', 'cli', 'desktop'])
    parser.add_argument('args', nargs=argparse.REMAINDER)
    options = parser.parse_args()
    try:
        if options.command == 'prepare':
            prepare()
        elif options.command == 'serve':
            serve()
        elif options.command == 'start':
            start()
        elif options.command == 'stop':
            stop_service()
        elif options.command == 'status':
            value = state_read()
            if value.get('state') == 'ready' and not 0 <= time.time() - value.get('updated_at', 0) < STALE_AFTER:
                value['state'] = 'stale'
            try:
                firewall_ready()
                value['firewall_check'] = 'passed'
            except (GuardError, OSError, ValueError, subprocess.SubprocessError):
                value['firewall_check'] = 'not_ready'
                value['state'] = 'not_ready'
            print(json.dumps(value, ensure_ascii=False))
        else:
            launch(options.command, options.args)
    except (GuardError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        # Never print subprocess output/configuration; either may contain secrets.
        message = str(error) if isinstance(error, GuardError) else type(error).__name__
        print('拒绝继续：' + message, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
