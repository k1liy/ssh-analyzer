#!/usr/bin/env python3

import argparse
import sys
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

try:
    from colorama import Fore, Style, init
    init()
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''

# cache for geoip lookups so we don't hit the api for the same IP twice
GEO_CACHE = {}


def find_auth_log():
    """find the auth log file"""
    paths = [
        '/var/log/auth.log',
        '/var/log/auth.log.1',
        '/var/log/secure',
        '/var/log/secure.1',
    ]
    for path in paths:
        if os.path.exists(path):
            return path
    return None


def parse_auth_log(filepath, days=None):
    """parse auth.log for failed and successful login attempts"""
    failed_attempts = []
    successful_logins = []
    invalid_users = Counter()

    # patterns we're looking for
    failed_pattern = re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+).*(?:Failed password|authentication failure).*?(?:from|rhost=)\s*(\S+)(?:.*user[= ]+(\S+))?'
    )
    invalid_user_pattern = re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+).*Invalid user\s+(\S+)\s+from\s+(\S+)'
    )
    success_pattern = re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+).*Accepted\s+(\w+)\s+for\s+(\S+)\s+from\s+(\S+)'
    )
    break_in_pattern = re.compile(
        r'(\w+\s+\d+\s+\d+:\d+:\d+).*BREAK-IN ATTEMPT'
    )

    current_year = datetime.now().year

    try:
        with open(filepath, 'r', errors='ignore') as f:
            for line in f:
                # failed password / auth failure
                match = failed_pattern.search(line)
                if match:
                    ts_str = match.group(1)
                    ip = match.group(2)
                    user = match.group(3) if match.group(3) else 'unknown'

                    try:
                        timestamp = datetime.strptime(f"{current_year} {ts_str}", "%Y %b %d %H:%M:%S")
                    except ValueError:
                        timestamp = None

                    if days and timestamp:
                        cutoff = datetime.now() - timedelta(days=days)
                        if timestamp < cutoff:
                            continue

                    failed_attempts.append({
                        'timestamp': timestamp,
                        'ip': ip,
                        'user': user,
                        'raw': line.strip()
                    })
                    continue

                # invalid user attempts
                match = invalid_user_pattern.search(line)
                if match:
                    ts_str = match.group(1)
                    user = match.group(2)
                    ip = match.group(3)

                    try:
                        timestamp = datetime.strptime(f"{current_year} {ts_str}", "%Y %b %d %H:%M:%S")
                    except ValueError:
                        timestamp = None

                    if days and timestamp:
                        cutoff = datetime.now() - timedelta(days=days)
                        if timestamp < cutoff:
                            continue

                    invalid_users[user] += 1
                    failed_attempts.append({
                        'timestamp': timestamp,
                        'ip': ip,
                        'user': user,
                        'raw': line.strip()
                    })
                    continue

                # successful logins
                match = success_pattern.search(line)
                if match:
                    ts_str = match.group(1)
                    method = match.group(2)
                    user = match.group(3)
                    ip = match.group(4)

                    try:
                        timestamp = datetime.strptime(f"{current_year} {ts_str}", "%Y %b %d %H:%M:%S")
                    except ValueError:
                        timestamp = None

                    successful_logins.append({
                        'timestamp': timestamp,
                        'ip': ip,
                        'user': user,
                        'method': method,
                    })

    except PermissionError:
        print(f"{Fore.RED}can't read {filepath} — try running as root{Style.RESET_ALL}")
        sys.exit(1)
    except FileNotFoundError:
        print(f"{Fore.RED}file not found: {filepath}{Style.RESET_ALL}")
        sys.exit(1)

    return failed_attempts, successful_logins, invalid_users


def geoip_lookup(ip):
    """get geographic info for an IP using the free ip-api.com service"""
    if ip in GEO_CACHE:
        return GEO_CACHE[ip]

    # skip private IPs
    if ip.startswith(('10.', '172.16.', '172.17.', '172.18.', '172.19.',
                       '172.20.', '172.21.', '172.22.', '172.23.',
                       '172.24.', '172.25.', '172.26.', '172.27.',
                       '172.28.', '172.29.', '172.30.', '172.31.',
                       '192.168.', '127.', '0.', '::1', 'fe80')):
        result = {'country': 'Private', 'city': 'LAN', 'isp': '-'}
        GEO_CACHE[ip] = result
        return result

    try:
        import requests
        resp = requests.get(f'http://ip-api.com/json/{ip}?fields=country,city,isp,org', timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            result = {
                'country': data.get('country', '?'),
                'city': data.get('city', '?'),
                'isp': data.get('isp', data.get('org', '?'))
            }
            GEO_CACHE[ip] = result
            return result
    except ImportError:
        pass
    except Exception:
        pass

    result = {'country': '?', 'city': '?', 'isp': '?'}
    GEO_CACHE[ip] = result
    return result


def analyze_patterns(failed_attempts):
    """look for attack patterns in the failed attempts"""
    patterns = []

    if not failed_attempts:
        return patterns

    # check for brute force (many attempts from same IP)
    ip_counts = Counter(a['ip'] for a in failed_attempts)
    for ip, count in ip_counts.most_common():
        if count >= 10:
            # check time span
            ip_attempts = [a for a in failed_attempts if a['ip'] == ip and a['timestamp']]
            if len(ip_attempts) >= 2:
                time_span = (ip_attempts[-1]['timestamp'] - ip_attempts[0]['timestamp']).total_seconds()
                rate = count / max(time_span, 1) * 60  # attempts per minute
                if rate > 5:
                    patterns.append({
                        'type': 'brute_force',
                        'ip': ip,
                        'attempts': count,
                        'rate': rate,
                        'description': f'{ip} made {count} attempts ({rate:.0f}/min) — likely brute force'
                    })

    # check for credential stuffing (many different usernames)
    ip_users = defaultdict(set)
    for a in failed_attempts:
        ip_users[a['ip']].add(a['user'])

    for ip, users in ip_users.items():
        if len(users) >= 5:
            patterns.append({
                'type': 'credential_stuffing',
                'ip': ip,
                'unique_users': len(users),
                'description': f'{ip} tried {len(users)} different usernames — credential stuffing'
            })

    # check for distributed attack (many IPs trying same user)
    user_ips = defaultdict(set)
    for a in failed_attempts:
        user_ips[a['user']].add(a['ip'])

    for user, ips in user_ips.items():
        if len(ips) >= 10:
            patterns.append({
                'type': 'distributed',
                'user': user,
                'source_ips': len(ips),
                'description': f'user "{user}" attacked from {len(ips)} different IPs — distributed attack'
            })

    return patterns


def print_summary(failed, successful, invalid_users, do_geoip=False, top_n=10):
    """print the full analysis"""
    print(f"\n{'=' * 65}")
    print(f"{Style.BRIGHT}{Fore.CYAN}  ssh log analysis{Style.RESET_ALL}")
    print(f"{'=' * 65}")

    print(f"\n{Style.BRIGHT}overview:{Style.RESET_ALL}")
    print(f"  failed attempts:     {Fore.RED}{len(failed)}{Style.RESET_ALL}")
    print(f"  successful logins:   {Fore.GREEN}{len(successful)}{Style.RESET_ALL}")

    if failed:
        timestamps = [a['timestamp'] for a in failed if a['timestamp']]
        if timestamps:
            print(f"  time range:          {min(timestamps).strftime('%Y-%m-%d %H:%M')} to {max(timestamps).strftime('%Y-%m-%d %H:%M')}")

    # top attacking IPs
    if failed:
        print(f"\n{Style.BRIGHT}top attacking IPs:{Style.RESET_ALL}")
        ip_counts = Counter(a['ip'] for a in failed)
        for ip, count in ip_counts.most_common(top_n):
            geo_str = ""
            if do_geoip:
                geo = geoip_lookup(ip)
                geo_str = f"  {Fore.CYAN}{geo['country']}, {geo['city']}{Style.RESET_ALL}"
                if geo['isp'] != '-' and geo['isp'] != '?':
                    geo_str += f" ({geo['isp']})"

            bar_len = min(int(count / max(1, ip_counts.most_common(1)[0][1]) * 30), 30)
            bar = '█' * bar_len
            print(f"  {ip:<20} {count:>5} attempts  {Fore.RED}{bar}{Style.RESET_ALL}{geo_str}")

    # top usernames tried
    if failed:
        print(f"\n{Style.BRIGHT}top usernames targeted:{Style.RESET_ALL}")
        user_counts = Counter(a['user'] for a in failed)
        for user, count in user_counts.most_common(top_n):
            print(f"  {user:<20} {count:>5} attempts")

    # invalid usernames (users that don't exist on the system)
    if invalid_users:
        print(f"\n{Style.BRIGHT}top non-existent usernames tried:{Style.RESET_ALL}")
        for user, count in invalid_users.most_common(top_n):
            print(f"  {Fore.YELLOW}{user:<20}{Style.RESET_ALL} {count:>5} attempts")

    # timeline
    if failed:
        print(f"\n{Style.BRIGHT}attack timeline (by hour):{Style.RESET_ALL}")
        hourly = Counter()
        for a in failed:
            if a['timestamp']:
                hourly[a['timestamp'].strftime('%Y-%m-%d %H:00')] += 1

        if hourly:
            max_count = max(hourly.values())
            for hour, count in sorted(hourly.items())[-24:]:  # last 24 time slots
                bar_len = min(int(count / max(1, max_count) * 40), 40)
                bar = '▓' * bar_len
                print(f"  {hour}  {count:>4}  {Fore.RED}{bar}{Style.RESET_ALL}")

    # successful logins
    if successful:
        print(f"\n{Style.BRIGHT}successful logins:{Style.RESET_ALL}")
        for login in successful[-20:]:  # show last 20
            ts = login['timestamp'].strftime('%Y-%m-%d %H:%M') if login['timestamp'] else '?'
            print(f"  {Fore.GREEN}{ts}{Style.RESET_ALL}  {login['user']:<15}  from {login['ip']:<20}  ({login['method']})")

    # attack patterns
    patterns = analyze_patterns(failed)
    if patterns:
        print(f"\n{Style.BRIGHT}{Fore.RED}detected attack patterns:{Style.RESET_ALL}")
        for p in patterns:
            icon = '!' if p['type'] == 'brute_force' else '*'
            print(f"  {Fore.RED}[{icon}]{Style.RESET_ALL} {p['description']}")

    # suggested firewall rules
    if failed:
        print(f"\n{Style.BRIGHT}suggested firewall blocks:{Style.RESET_ALL}")
        ip_counts = Counter(a['ip'] for a in failed)
        bad_ips = [ip for ip, count in ip_counts.most_common(5) if count >= 5]
        if bad_ips:
            for ip in bad_ips:
                if not ip.startswith(('10.', '192.168.', '172.16.', '127.')):
                    print(f"  sudo iptables -A INPUT -s {ip} -j DROP")
                    print(f"  # or with ufw: sudo ufw deny from {ip}")
            print(f"\n  {Fore.CYAN}or install fail2ban and let it handle this automatically{Style.RESET_ALL}")
        else:
            print(f"  {Fore.GREEN}no IPs with enough attempts to warrant blocking{Style.RESET_ALL}")

    print(f"\n{'=' * 65}\n")


def main():
    parser = argparse.ArgumentParser(
        description="analyze SSH login attempts from auth.log"
    )
    parser.add_argument('-f', '--file', help='path to auth.log (default: auto-detect)')
    parser.add_argument('-d', '--days', type=int, help='only look at the last N days')
    parser.add_argument('-g', '--geoip', action='store_true', help='do GeoIP lookups on attacking IPs')
    parser.add_argument('-n', '--top', type=int, default=10, help='number of top entries to show (default: 10)')
    parser.add_argument('-j', '--json', help='save results to JSON file')

    args = parser.parse_args()

    if os.geteuid() != 0:
        print(f"{Fore.YELLOW}heads up: you might need root to read auth.log. trying anyway...{Style.RESET_ALL}")

    if args.file:
        logfile = args.file
    else:
        logfile = find_auth_log()
        if not logfile:
            print(f"{Fore.RED}couldn't find auth.log. try specifying it with -f{Style.RESET_ALL}")
            print("common locations: /var/log/auth.log, /var/log/secure")
            sys.exit(1)

    print(f"reading {logfile}...")

    failed, successful, invalid_users = parse_auth_log(logfile, days=args.days)
    print_summary(failed, successful, invalid_users, do_geoip=args.geoip, top_n=args.top)

    if args.json:
        import json
        output = {
            'source': logfile,
            'total_failed': len(failed),
            'total_successful': len(successful),
            'top_attacking_ips': dict(Counter(a['ip'] for a in failed).most_common(20)),
            'top_usernames': dict(Counter(a['user'] for a in failed).most_common(20)),
            'invalid_users': dict(invalid_users.most_common(20)),
            'patterns': analyze_patterns(failed),
        }
        with open(args.json, 'w') as f:
            json.dump(output, f, indent=2, default=str)
        print(f"{Fore.GREEN}results saved to {args.json}{Style.RESET_ALL}")


if __name__ == '__main__':
    main()
