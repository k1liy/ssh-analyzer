# ssh-analyzer

parses your auth.log and shows you who's been trying to break into your SSH. top attacking IPs, most targeted usernames, attack timelines, brute force detection, and optional GeoIP lookups.

if you've ever run a public-facing SSH server, you already know the logs are full of garbage from bots. this makes it readable.

## what it does

- pulls failed login attempts from /var/log/auth.log
- shows top attacking IPs with attempt counts
- shows most targeted usernames (root, admin, test, etc.)
- detects brute force patterns (high-rate attempts from single IPs)
- detects credential stuffing (many different usernames from one IP)
- detects distributed attacks (many IPs targeting the same username)
- optional GeoIP lookup — see what country the attacks come from
- hourly attack timeline so you can see when the hammering happens
- suggests iptables/ufw rules for the worst offenders

## install

```
pip3 install colorama
```

for GeoIP lookups (optional but recommended):

```
pip3 install requests
```

## usage

basic analysis:

```
sudo python3 ssh_analyzer.py
```

needs root because auth.log is only readable by root.

only look at the last 7 days:

```
sudo python3 ssh_analyzer.py -d 7
```

with GeoIP lookups:

```
sudo python3 ssh_analyzer.py -g
```

show top 20 instead of top 10:

```
sudo python3 ssh_analyzer.py -n 20
```

use a specific log file:

```
sudo python3 ssh_analyzer.py -f /var/log/auth.log.1
```

save results to JSON:

```
sudo python3 ssh_analyzer.py -g -j results.json
```

## example output

```
=====================================================================
  ssh log analysis
=====================================================================

overview:
  failed attempts:     4,287
  successful logins:   12
  time range:          2024-01-10 00:12 to 2024-01-17 14:30

top attacking IPs:
  103.144.42.198        1,203 attempts  ██████████████████████████████  China, Beijing (Alibaba)
  185.224.128.55          847 attempts  █████████████████████           Russia, Moscow
  45.148.10.72            392 attempts  █████████                      Netherlands

top usernames targeted:
  root                  2,849 attempts
  admin                   534 attempts
  test                    201 attempts
  user                    187 attempts
  ubuntu                  143 attempts

detected attack patterns:
  [!] 103.144.42.198 made 1203 attempts (42/min) — likely brute force
  [*] 185.224.128.55 tried 89 different usernames — credential stuffing

suggested firewall blocks:
  sudo iptables -A INPUT -s 103.144.42.198 -j DROP
  sudo iptables -A INPUT -s 185.224.128.55 -j DROP
```

## geoip

uses the free ip-api.com service. it's rate-limited to 45 requests per minute, so if you have hundreds of unique IPs it'll take a bit. results are cached per-run so the same IP doesn't get looked up twice.

no account or API key needed.

## all options

```
-f, --file    path to auth.log (default: auto-detect)
-d, --days    only analyze the last N days
-g, --geoip   do GeoIP lookups on attacking IPs
-n, --top     number of top entries to show (default: 10)
-j, --json    save results to JSON file
```

## notes

- only works on systems using auth.log (debian/ubuntu/parrot) or secure log (rhel/centos)
- the GeoIP service is free but don't abuse it. for serious use, grab the MaxMind GeoLite2 database
- if you're seeing thousands of failed attempts, just install fail2ban: `sudo apt install fail2ban`
