#!/usr/bin/env python3
"""Standalone Hysteria UDP Manager & Online App (:8888) for Ubuntu/Debian."""
import argparse
import datetime as dt
import fcntl
import getpass
import grp
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import accounts
import udp_runtime

CONFIG_PATH = Path('/etc/vpnmanager/udp-panel.json')
STATE_DIR = Path('/var/lib/vpnmanager')
RUN_DIR = Path('/run/vpnmanager')
ADMISSION_FILE = RUN_DIR / 'udp-admission.json'
ADMISSION_LOCK = RUN_DIR / 'udp-admission.lock'
GROUP = 'vpnmanager'
UDP_SERVICE = 'vpnmanager-udp'
ONLINE_SERVICE = 'vpnmanager-udp-online'

DEFAULTS = {
    'host': '0.0.0.0',
    'endpoint': '',
    'udp_port': 36712,
    'udp_port_range': '10000-65000',
    'udp_idle_timeout': udp_runtime.DEFAULT_IDLE_TIMEOUT,
    'udp_up_mbps': 100,
    'udp_down_mbps': 100,
    'udp_obfs': 'svpn',
    'online_host': '0.0.0.0',
    'online_port': 8888,
    'online_app_limit': 2500,
    'online_app_enabled': True,
    'limiter_enabled': False,
}

SERVICES = {'udp': UDP_SERVICE}


def root():
    if os.geteuid() != 0:
        raise ValueError('Run this command as root (sudo).')


def run(*args, **kwargs):
    return subprocess.run(list(args), check=True, text=True, **kwargs)


def capture(*args):
    return run(*args, capture_output=True).stdout.strip()


def load():
    if not CONFIG_PATH.exists():
        return dict(DEFAULTS)
    try:
        data = json.loads(CONFIG_PATH.read_text())
        if isinstance(data, dict):
            return {**DEFAULTS, **data}
    except (OSError, ValueError):
        pass
    return dict(DEFAULTS)


def write(path, text, mode=0o600):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(target.name + '.new')
    temp.write_text(text)
    temp.chmod(mode)
    os.replace(temp, target)


def save(config):
    merged = {**DEFAULTS, **config}
    write(CONFIG_PATH, json.dumps(merged, indent=2) + '\n')


def port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError('Port must be between 1 and 65535.')
    return number


def endpoint(value):
    val = (value or '').strip()
    if not val or len(val) > 253 or not re.fullmatch(r'[A-Za-z0-9.:-]+', val):
        raise ValueError('Enter a valid public IP address or domain name.')
    return val


def ensure_group():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    RUN_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        grp.getgrnam(GROUP)
    except KeyError:
        run('groupadd', '--system', GROUP)


def users():
    ensure_group()
    members = set(grp.getgrnam(GROUP).gr_mem)
    gid = grp.getgrnam(GROUP).gr_gid
    return sorted(
        entry.pw_name
        for entry in pwd.getpwall()
        if entry.pw_name in members or entry.pw_gid == gid
    )


def managed(username):
    valid_user(username)
    if username not in users():
        raise ValueError('This account is not managed by UDP Panel.')


def valid_user(username):
    if not re.fullmatch(r'[a-z][a-z0-9_-]{0,30}', username):
        raise ValueError('Use 1-31 lowercase letters, digits, _ or -; start with a letter.')
    return username


def validate_password(value):
    if not isinstance(value, str) or not value or any(ch in value for ch in ':\r\n\0'):
        raise ValueError('Password must be at least 1 char without :, NUL or newlines.')
    return value


def set_password(username, secret):
    valid_user(username)
    validate_password(secret)
    run('chpasswd', '-c', 'SHA512', input=f'{username}:{secret}\n')
    accounts.update(username, password=secret)


def get_expiry_display(username):
    try:
        out = capture('chage', '-l', username)
        for line in out.splitlines():
            if line.lower().startswith('account expires'):
                val = line.split(':', 1)[1].strip()
                return val or 'Never'
    except subprocess.SubprocessError:
        pass
    return 'Unknown'


def set_expiry(username, days):
    days = int(days)
    if not 1 <= days <= 3650:
        raise ValueError('Days must be between 1 and 3650.')
    exp_date = dt.date.today() + dt.timedelta(days=days)
    run('chage', '-E', exp_date.isoformat(), username)
    subprocess.run(['usermod', '-U', username], check=False)
    accounts.update(username, expires_at=None)
    return exp_date


def renew_user(username, days):
    managed(username)
    exp_date = set_expiry(username, days)
    print(f'Renewed UDP user "{username}" until {exp_date} (+{int(days)} days).')


def create_user(username, days, secret=None, limit=1):
    ensure_group()
    valid_user(username)
    limit = max(1, int(limit))
    try:
        pwd.getpwnam(username)
        raise ValueError('System user already exists.')
    except KeyError:
        pass
    run('useradd', '-M', '-g', GROUP, '-s', '/usr/sbin/nologin', username)
    try:
        if secret is None:
            p1 = validate_password(getpass.getpass('New password: '))
            p2 = getpass.getpass('Repeat password: ')
            if p1 != p2:
                raise ValueError('Passwords do not match.')
            set_password(username, p1)
        else:
            set_password(username, secret)
        exp_date = set_expiry(username, days)
        accounts.update(username, limit=limit)
    except BaseException:
        subprocess.run(['userdel', username], check=False)
        accounts.remove(username)
        raise
    print(f'Created UDP user "{username}" (limit={limit}, expires={exp_date}).')


def delete_user(username):
    valid_user(username)
    disconnect_user(username)
    subprocess.run(['userdel', username], check=False)
    accounts.remove(username)
    print(f'Deleted UDP user "{username}".')


def disconnect_user(username):
    managed(username)
    if username in udp_runtime.sessions():
        subprocess.run(['systemctl', 'restart', UDP_SERVICE], check=False)
    subprocess.run(['pkill', '-TERM', '-u', username], check=False)


def expire_users():
    records = accounts.load()
    now = time.time()
    for username in users():
        try:
            fields = capture('getent', 'shadow', username).split(':')
        except subprocess.SubprocessError:
            continue
        is_locked = len(fields) > 1 and fields[1].startswith(('!', '*'))
        if accounts.expired(records.get(username, {}), fields, now=now) or is_locked:
            if not is_locked:
                subprocess.run(['usermod', '-L', username], check=False)
            disconnect_user(username)


def _prune_admission(data):
    live_addrs = set(udp_runtime.sessions())
    now = time.time()
    for key, row in list(data.items()):
        if now - row.get('created', 0) > 60 and key not in live_addrs:
            del data[key]


def reserve(m, user, protocol, token, pid):
    managed(user)
    key = str(token)
    RUN_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    with ADMISSION_LOCK.open('a') as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = json.loads(ADMISSION_FILE.read_text()) if ADMISSION_FILE.exists() else {}
        _prune_admission(data)
        cfg = m.load()
        if cfg.get('limiter_enabled'):
            limit = int(accounts.load().get(user, {}).get('limit', 1))
            active_for_user = sum(
                1 for k, row in data.items() if row.get('user') == user and k != key
            )
            if active_for_user >= limit:
                return False
        data[key] = {'user': user, 'pid': pid, 'created': data.get(key, {}).get('created', time.time())}
        temp = ADMISSION_FILE.with_suffix('.new')
        temp.write_text(json.dumps(data))
        temp.chmod(0o600)
        os.replace(temp, ADMISSION_FILE)
        return True


def release(protocol, token):
    key = str(token)
    if not ADMISSION_FILE.exists():
        return
    RUN_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    with ADMISSION_LOCK.open('a') as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not ADMISSION_FILE.exists():
            return
        data = json.loads(ADMISSION_FILE.read_text())
        data.pop(key, None)
        temp = ADMISSION_FILE.with_suffix('.new')
        temp.write_text(json.dumps(data))
        temp.chmod(0o600)
        os.replace(temp, ADMISSION_FILE)


sys.modules.setdefault('admission', sys.modules[__name__])


def service_unit(name, command, extra=''):
    write(
        f'/etc/systemd/system/{name}.service',
        f'''[Unit]
Description=UDP Panel {name}
After=network.target
[Service]
Type=simple
ExecStart={command}
Restart=on-failure
RestartSec=3
{extra}
[Install]
WantedBy=multi-user.target
''',
        0o644,
    )


def wait_udp_listener(number, timeout=45):
    began = time.monotonic()
    deadline = began + timeout
    while True:
        out = subprocess.run(
            ['ss', '-H', '-lun', 'sport', '=', str(number)],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        if out:
            return
        state = subprocess.run(
            ['systemctl', 'show', UDP_SERVICE, '--property=ActiveState', '--value'],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        if state in ('failed', 'inactive') or time.monotonic() >= deadline:
            logs = subprocess.run(
                ['journalctl', '-u', UDP_SERVICE, '-n', '30', '--no-pager', '-o', 'cat'],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            raise ValueError(f'UDP failed to open port {number} ({state}).\n{logs}')
        time.sleep(0.3)


def start(name, config):
    if name != 'udp':
        raise ValueError('Only UDP service is supported.')
    script_path = str(Path(__file__).resolve())
    service_unit(UDP_SERVICE, f'/usr/bin/python3 {script_path} serve-udp', 'ReadWritePaths=/run /var/lib/vpnmanager /etc/vpnmanager /usr/local/lib/vpnmanager')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', UDP_SERVICE)
    run('systemctl', 'restart', UDP_SERVICE)
    wait_udp_listener(port(config['udp_port']))
    save(config)
    print(f'UDP server started on UDP port {config["udp_port"]} (range {config["udp_port_range"]}).')


def setup_online_service(config):
    script_path = str(Path(__file__).resolve())
    service_unit(ONLINE_SERVICE, f'/usr/bin/python3 {script_path} serve-online')
    run('systemctl', 'daemon-reload')
    if config.get('online_app_enabled', True):
        run('systemctl', 'enable', '--now', ONLINE_SERVICE)
        run('systemctl', 'restart', ONLINE_SERVICE)
    else:
        subprocess.run(['systemctl', 'disable', '--now', ONLINE_SERVICE], check=False)


def udp_online_users():
    managed_set = set(users())
    raw_sessions = udp_runtime.sessions()
    return [u for u in raw_sessions if isinstance(u, str) and u in managed_set]


def online_summary():
    active = udp_online_users()
    return {
        'udp': len(active),
        'total': len(active),
        'users': active,
    }


class OnlineHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split('?', 1)[0]
        cfg = load()
        if not cfg.get('online_app_enabled', True):
            self.send_error(404, 'Online App disabled')
            return
        if path not in ('/server/online_app', '/udpserver/online_app', '/server/online', '/udpserver/online', '/online', '/health'):
            self.send_error(404, 'Not found')
            return
        summary = online_summary()
        if path == '/health':
            body = b'{"status":"ok"}'
            ctype = 'application/json'
        elif path.endswith('online_app'):
            body = json.dumps({
                'onlines': str(summary['total']),
                'limite': str(int(cfg.get('online_app_limit', 2500))),
            }).encode()
            ctype = 'application/json'
        else:
            body = str(summary['total']).encode()
            ctype = 'text/plain'
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)


def serve_online():
    cfg = load()
    host = cfg.get('online_host', '0.0.0.0')
    p = port(cfg.get('online_port', 8888))

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    print(f'UDP Online App listening on http://{host}:{p}/server/online_app', flush=True)
    Server((host, p), OnlineHandler).serve_forever()


def print_status(cfg):
    host_display = cfg.get('endpoint') or cfg.get('host', '0.0.0.0')
    p = cfg.get('online_port', 8888)
    state = 'ON' if cfg.get('online_app_enabled', True) else 'OFF'
    summary = online_summary()
    print('=' * 46)
    print('  HYSTERIA UDP MANAGER (UDP ONLY)')
    print('=' * 46)
    print(f'  Endpoint / IP : {cfg.get("endpoint") or "(not set)"}')
    print(f'  UDP Port      : {cfg.get("udp_port")} (Hop: {cfg.get("udp_port_range")})')
    print(f'  UDP Obfs      : {cfg.get("udp_obfs") or "svpn"}')
    print(f'  Online Users  : {summary["total"]}')
    print(f'  ONLINE APP    : {state} (Port {p})')
    print(f'  Link 1        : http://{host_display}:{p}/server/online_app')
    print(f'  Link 2        : http://{host_display}:{p}/udpserver/online_app')
    print('=' * 46)


def menu():
    ensure_group()
    while True:
        cfg = load()
        print_status(cfg)
        print('  1. Setup / Configure UDP Server')
        print('  2. Add UDP User')
        print('  3. Delete UDP User')
        print('  4. List UDP Users & Expiry')
        print('  5. View Online Users (Live)')
        print('  6. Toggle / Configure ONLINE APP (:8888)')
        print('  7. Restart UDP Server')
        print('  8. Renew UDP User Expiry')
        print('  0. Exit')
        choice = input('Select option: ').strip()
        try:
            if choice == '1':
                ep = endpoint(input(f'Public IP or Domain [{cfg.get("endpoint", "")}]: ').strip() or cfg.get('endpoint', ''))
                uport = port(input(f'UDP Port [{cfg.get("udp_port", 36712)}]: ').strip() or cfg.get('udp_port', 36712))
                prange = input(f'Port Hop Range [{cfg.get("udp_port_range", "10000-65000")}]: ').strip() or cfg.get('udp_port_range', '10000-65000')
                cur_obfs = str(cfg.get('udp_obfs') or 'svpn').strip() or 'svpn'
                obfs_input = input(f'UDP Obfs [{cur_obfs}]: ').strip()
                cfg['endpoint'] = ep
                cfg['udp_port'] = uport
                cfg['udp_port_range'] = prange
                cfg['udp_obfs'] = obfs_input or cur_obfs
                cfg.setdefault('enabled', [])
                if 'udp' not in cfg['enabled']:
                    cfg['enabled'].append('udp')
                save(cfg)
                udp_runtime.configure(sys.modules[__name__], cfg, uport)
                setup_online_service(cfg)
            elif choice == '2':
                uname = valid_user(input('Username: ').strip())
                upass = input('Password (leave blank for hidden prompt): ').strip() or None
                days = int(input('Validity days [30]: ').strip() or '30')
                limit = int(input('Max UDP connections [1]: ').strip() or '1')
                create_user(uname, days, secret=upass, limit=limit)
            elif choice == '3':
                uname = valid_user(input('Username to delete: ').strip())
                delete_user(uname)
            elif choice == '4':
                recs = accounts.load()
                ulist = users()
                if not ulist:
                    print('No UDP users found.')
                for u in ulist:
                    rec = recs.get(u, {})
                    pw = rec.get('password') or '(hidden)'
                    lim = rec.get('limit', 1)
                    exp = get_expiry_display(u)
                    print(f'  - User: {u} | Pass: {pw} | Expires: {exp} | Limit: {lim}')
            elif choice == '5':
                s = online_summary()
                print(f'Total online UDP users: {s["total"]}')
                for u in s['users']:
                    print(f'  * {u}')
            elif choice == '6':
                toggle = input(f'Enable ONLINE APP? (y/n) [{"y" if cfg.get("online_app_enabled", True) else "n"}]: ').strip().lower()
                if toggle == 'y':
                    cfg['online_app_enabled'] = True
                elif toggle == 'n':
                    cfg['online_app_enabled'] = False
                new_port = input(f'Online App Port [{cfg.get("online_port", 8888)}]: ').strip()
                if new_port:
                    cfg['online_port'] = port(new_port)
                new_lim = input(f'Limite value [{cfg.get("online_app_limit", 2500)}]: ').strip()
                if new_lim:
                    cfg['online_app_limit'] = int(new_lim)
                save(cfg)
                setup_online_service(cfg)
            elif choice == '7':
                cfg = load()
                udp_runtime.configure(sys.modules[__name__], cfg, port(cfg['udp_port']))
                setup_online_service(cfg)
            elif choice == '8':
                uname = valid_user(input('Username to renew: ').strip())
                days = int(input('Extend days [30]: ').strip() or '30')
                renew_user(uname, days)
            elif choice == '0':
                break
            else:
                print('Invalid choice.')
        except Exception as exc:
            print(f'Error: {exc}')
        if choice != '0':
            input('\nPress Enter to continue...')


def main():
    root()
    ensure_group()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', default='menu', choices=['menu', 'serve-udp', 'serve-online', 'online', 'expire'])
    args = parser.parse_args()
    if args.command == 'menu':
        menu()
    elif args.command == 'serve-udp':
        sys.exit(udp_runtime.serve(sys.modules[__name__]))
    elif args.command == 'serve-online':
        serve_online()
    elif args.command == 'online':
        print(json.dumps(online_summary(), indent=2))
    elif args.command == 'expire':
        expire_users()


if __name__ == '__main__':
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print('\nClosed.')
    except Exception as error:
        print(f'Error: {error}', file=sys.stderr)
        sys.exit(1)
