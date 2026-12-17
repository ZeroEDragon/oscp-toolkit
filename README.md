
# OSCP Toolkit

This repo holds a small suite of tools made for usage during the OSCP exam. These are mostly vibecoded.

## rafinha-scan.sh

Rafinha is a script based on the older [nmapAutomator](https://github.com/21y4d/nmapAutomator), with a few more features.
- Allows for scanning of multiple targets at the same time;
- Made for faster scanning: as soon as a service port is found, related service scans start immediatly;
- Outputs its results in an organised manner, so that it can be digested by other tools, such as an automated assessment app, such as the bundled kikinho.

## kikinho-report.sh

Kikinho uses the .xsl file as a template to generate an easy to read html file containing the results extracted with rafinha. 
- Kikinho can be used while rafinha is running;
- Allows for an organised view by scanned services, ports and hosts;
- Easy to use.

---
## Cheatsheet

**Targets**
```
./rafinha-scan.sh 192.168.1.5                      # one IP
./rafinha-scan.sh 192.168.1.5 192.168.1.6 box.htb  # several at once (all in parallel)
./rafinha-scan.sh box.htb                          # hostname → scanned as a vhost of its IP
./rafinha-scan.sh 172.16.5.0/24                    # CIDR: ping-sweep, then scan live hosts
./rafinha-scan.sh -f exam.txt                      # targets from a file
```

**Resume / redo**
```
./rafinha-scan.sh -f exam.txt                      # run it again = resume where it stopped
./rafinha-scan.sh --fresh 192.168.1.5              # forget progress, redo that host
./rafinha-scan.sh dev.box.htb                      # new vhost on a scanned box: only that vhost runs, merged into the summary
```

**Lighter / faster**
```
./rafinha-scan.sh --no-udp 192.168.1.5             # skip UDP (no sudo needed)
./rafinha-scan.sh --no-full 192.168.1.5            # top-1000 ports only, no -p-
./rafinha-scan.sh --no-vuln 192.168.1.5            # skip searchsploit / vulners / vuln scripts
./rafinha-scan.sh --no-full --no-udp --no-vuln 192.168.1.5   # quick look
```

**Web**
```
./rafinha-scan.sh --all-vhosts 192.168.1.5         # fuzz every vhost, even ones serving the same page
```

**Active Directory**
```
./rafinha-scan.sh -d corp.local 172.16.5.10        # set the domain for zone transfer, kerbrute, AS-REP
```

**Routing**
```
./rafinha-scan.sh --force 10.20.30.40              # scan even if it isn't routed through the VPN/pivot
```

**Summaries**
```
./rafinha-scan.sh --summary 192.168.1.5            # snapshot of one host (safe while it's scanning)
./rafinha-scan.sh --summary box.htb                # same, by hostname
./rafinha-scan.sh --summary                        # rebuild every host + scans/summary.{txt,xml}
```

**Output location**
```
./rafinha-scan.sh -o ~/exam/scans -f exam.txt      # write somewhere other than ./scans
./rafinha-scan.sh -o ~/exam/scans --summary        # summaries for that location
```

**Tuning via environment variables**
```
NIKTO_MAXTIME=8m FEROX2_TIME_LIMIT=10m ./rafinha-scan.sh -f exam.txt     # finish sooner
FEROX_TIME_LIMIT=20m FEROX_THREADS=30 ./rafinha-scan.sh box.htb          # longer, gentler fuzzing
WL_DIR_SMALL=/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt ./rafinha-scan.sh box.htb   # different wordlist
KERBRUTE_TIMEOUT=15m ./rafinha-scan.sh -d corp.local 172.16.5.10         # cap kerbrute
```

**Combined**
```
./rafinha-scan.sh -o ~/exam/scans --no-vuln -f exam.txt                  # exam start: quick results, skip the slow vuln scripts
./rafinha-scan.sh -o ~/exam/scans -d corp.local --no-udp 172.16.5.0/24   # after pivoting into the AD subnet
./rafinha-scan.sh -h                                                     # full help
```

---


## Requirements

Built for Kali. Required: `bash` 4+, `nmap`, `curl`, `python3` (summaries), `ip` (route check).

Everything else is optional — a missing tool is reported once at start-up and its
steps are skipped:

| Area | Tools |
|---|---|
| Web | `whatweb`, `nikto`, `feroxbuster`, `sslscan`, `chromium` (or `cutycapt` / `gowitness`) for screenshots |
| CMS | `wpscan`, `joomscan`, `droopescan` |
| SMB / AD | `nxc`, `smbmap`, `smbclient`, `enum4linux-ng`, `rpcclient`, `kerbrute`, `impacket-GetNPUsers` |
| Other services | `ldapsearch`, `dnsrecon`, `dig`, `host`, `showmount`, `odat`, `smtp-user-enum`, `onesixtyone`, `snmp-check`, `snmpwalk` |
| Vulns | `searchsploit` (plus nmap's `vulners` script, which needs internet) |
| Misc | `flock` (stops two runs from fighting over one host) |

Wordlists come from `wordlists` and `seclists`:

```bash
sudo apt install seclists wordlists feroxbuster nikto whatweb sslscan enum4linux-ng \
     smbmap onesixtyone snmp-check wpscan kerbrute odat chromium
```

## Usage

```
./rafinha-scan.sh [options] <target> [target...]
```

| Target | Example | What happens |
|---|---|---|
| IP | `10.10.10.5` | Full scan of that host |
| Hostname | `box.htb` | Resolved (e.g. via `/etc/hosts`), scanned as a vhost of its IP; results go into `scans/<IP>/` |
| CIDR | `172.16.5.0/24` | Ping sweep, then each live host is scanned (useful after a pivot; hosts that block ping are missed) |

| Option | Meaning |
|---|---|
| `-f FILE` | Read targets from a file, one per line (`#` comments allowed) |
| `-d DOMAIN` | AD / DNS domain. Normally auto-detected from LDAP, SMB or nmap output |
| `-o DIR` | Output root (default `./scans`) |
| `--fresh` | Ignore previous progress for these hosts and redo everything |
| `--summary` | Only rebuild `summary.txt` / `summary.xml` from what is on disk. With no target, rebuilds every host |
| `--all-vhosts` | Fuzz every vhost, even ones serving the same page as another name or the IP |
| `--force` | Scan targets even when they are not routed through a VPN / pivot (see [Route check](#route-check)) |
| `--no-full` | Skip the full `-p-` TCP scan |
| `--no-udp` | Skip UDP |
| `--no-vuln` | Skip searchsploit / vulners / nmap vuln scripts |
| `-h` | Help |

Ctrl-C stops every tool the script started. Re-run the same command to resume.

## What runs, and when

### Nmap phases (per host, all hosts in parallel)

| # | Phase | Command (simplified) |
|---|---|---|
| 1 | Quick scan, streamed | `nmap -T4 --open -Pn -v` (top 1000) |
| 2 | Scripts + versions | `nmap -sCV -p<quick ports>` |
| 3 | Full TCP, streamed | `nmap -p- --max-retries 2 --max-rate 500 -T4 -v` |
| 3b | Scripts + versions on new ports | `nmap -sCV -p<extra ports>` |
| 4 | UDP top 100, streamed — **runs alongside phase 3** | `sudo nmap -sU --top-ports 100`, then `-sU -sCV` on open ports |
| 5 | Vuln checks | `searchsploit --nmap`, `nmap --script vulners` (CVSS ≥ 7), `nmap --script vuln` — Windows dynamic RPC ports (msrpc on 49152+) are left out |

"Streamed" means the script reads nmap's `Discovered open port …` lines as they
are printed and starts service modules right away — it does not wait for the scan
to finish. After each `-sCV` phase the service names are checked again, which
catches services on non-standard ports (e.g. HTTP on 14080, FTP on 14020).

### Service modules

Each module runs in the background and runs **once per host / port**, no matter
how many phases or runs see the port.

| Trigger | What runs |
|---|---|
| Any port answering HTTP(S) | whatweb, headers, screenshot, nikto, feroxbuster (+ sslscan for HTTPS) — for the IP **and** every vhost, see below |
| WordPress / Joomla / Drupal (whatweb or nmap `http-generator`) | wpscan `-e ap,u` / joomscan / droopescan |
| 21 / ftp | `nxc ftp` anonymous login + listing |
| 25, 587 / smtp | `smtp-user-enum -M VRFY` |
| 53 / domain | `dig -x`, `dnsrecon` (subnet + 127.0.0.0/24), zone transfer once the domain is known |
| 88 / kerberos (a DC) | rpcclient null user list → AS-REP roast → kerbrute (xato-10M) → AS-REP roast on merged list. Users in `recon/users.txt`, hashes in `recon/asrep_hashes_<ip>.txt` |
| 139, 445 / smb | `nxc smb` null + guest `--shares` (retried once on timeout), smbmap, `smbclient -N -L`, `nmap --script vuln`, `enum4linux-ng -A` |
| 389, 3268 / ldap | naming contexts, anonymous base-DN dump, nmap `ldap-search` |
| 111, 2049 / nfs | `showmount -e` |
| 1521 / oracle | `odat sidguesser`, then `passwordguesser` with the SID it finds |
| 161/udp / snmp | onesixtyone (community brute), then snmp-check + snmpwalk (+ `nsExtendObjects`) with the community found |

WinRM / HTTPAPI ports (5985, 5986, 47001) are never web-fuzzed.


## Output layout

```
scans/
├── summary.txt / summary.xml        every host in scans/
├── skipped_no_route.txt             targets refused by the route check (if any)
└── <ip>/
    ├── nmap/                        Port_, Script_, Full_, Full_Extra_, UDP_, UDP_Extra_, CVEs_, Vulns_, searchsploit_
    ├── webfuzz/                     ferox_<host>_<port>.txt (+ ferox2_ fallback, + *.TIMEOUT.txt)
    ├── recon/                       everything else: whatweb_, headers_, nikto_, smb*, nxc_*, enum4linux_, users.txt, …
    ├── print-of-web-page-<port>.png            screenshot of http(s)://<ip>:<port>
    ├── print-of-web-page-<vhost>-<port>.png    screenshot of each vhost
    ├── summary.txt / summary.xml
    ├── rafinha.log                  timeline: every tool start / finish
    ├── web_targets.tsv              every web target and whether it was fuzzed
    ├── vhosts.txt                   hostnames given on the command line
    ├── discovered_hostnames.txt     names seen in redirects / certificates
    └── .state/                      resume bookkeeping (safe to ignore)
```

Each output file starts with a `#` line holding the date and the exact command,
so any step can be re-run by hand.


## Web scanning and vhosts

For every web port the script scans the bare IP **and every hostname in
`/etc/hosts` that points at that IP**, plus hostnames given on the command line.
`/etc/hosts` is re-read each time a web port is found, so names you add mid-run
are picked up for ports found later.

- **Duplicate vhosts are fuzzed once.** Each name's root page is fingerprinted
  (status, redirect, and a hash of the body with the hostname and CSRF / viewstate
  tokens masked out). A name that serves the same page as the IP or another name is
  listed as `same page as X — not fuzzed`. `--all-vhosts` turns this off.
- **Hostnames you do not have yet are reported.** If a redirect or TLS certificate
  mentions a name that does not resolve to the target, the script prints the exact
  fix, and the summary repeats it:
  ```
  echo '192.168.1.5 web01.corp.local' | sudo tee -a /etc/hosts && rafinha-scan web01.corp.local
  ```
- **feroxbuster** follows redirects (`-r`), recurses to depth 2 with extensions
  picked from the tech stack (`php`, `asp,aspx`, `jsp`, always `txt,html`) and
  `--smart`. If it finds nothing, a second pass runs with raft-medium at depth 1.
- **Windows web servers** (IIS, `Win32`/`Win64` in the Server header, or nmap OS
  Windows) get lowercased wordlists, because Windows paths are case-insensitive
  and `/CMS`, `/cms`, `/Cms` would otherwise be recursed into separately.



## Resuming, and adding a hostname later

Progress is tracked per host: a finished nmap phase or service module is skipped
on the next run; anything that was interrupted runs again.

```bash
./rafinha-scan.sh -f exam.txt        # Ctrl-C, reboot, VPN drop …
./rafinha-scan.sh -f exam.txt        # same command → "RESUMING — finished work is skipped"
./rafinha-scan.sh --fresh 10.0.0.5   # start that host over
```

**Found a new hostname during the exam?** Add it to `/etc/hosts` and scan the name:

```bash
echo '10.0.0.5 dev.box.htb' | sudo tee -a /etc/hosts
./rafinha-scan.sh dev.box.htb
```

It resolves to the IP that was already scanned, skips everything that is done,
runs the web modules for the new name on every known web port, and rebuilds the
summary with it included. This also works **while the first scan of that IP is
still running**: the second run only does the new vhost, and the running scan
picks the name up for ports it finds later.


## Route check

Before sending anything, each target is checked with `ip route get`. A target is
**skipped** when its traffic would only fall through your default route (e.g.
`eth0` → your LAN / the internet) instead of going into the lab:

```
[!] skip 172.16.5.10 — not routed through the VPN/pivot (would use the default route: via 192.168.1.1 dev eth0).
```

Allowed: anything with a specific route (`tun0`, a ligolo interface, a directly
connected subnet) or a default route that itself goes through a tunnel. Skipped
targets are listed at start-up, at the end, and in `scans/skipped_no_route.txt`.
After pivoting, add the route and re-run:

```bash
sudo ip route add 172.16.5.0/24 dev ligolo
./rafinha-scan.sh 172.16.5.0/24
```

`--force` scans regardless.

## Time limits and incomplete scans

Every tool runs under a time limit so nothing can hang the run. When one is hit:

- feroxbuster writes `webfuzz/ferox_<host>_<port>.TIMEOUT.txt` next to its
  (partial) results, explaining what happened and giving a tighter command to
  re-run by hand;
- the summary opens with an `!!! INCOMPLETE SCANS` block listing every tool that
  was cut short (removed again once a later run finishes it).

Hitting the feroxbuster limit on a large site (CMS, ASP.NET app) is normal — the
partial results are still there.


## Summaries

Rebuilt from the files on disk at the end of every run (and on demand with
`--summary`), so resumed scans and late vhosts always show up.
Both summary.txt and summary.xml files hold the same information in different formats.

The raw nmap XML (`nmap/Script_*.xml`, `Full_Extra_*.xml`, `UDP_Extra_*.xml`) is
there too for tools that read nmap's own format.


## How long it takes

Measured on an OSCP lab (8 hosts in parallel over the VPN), from the start of each host:

| Milestone | Time |
|---|---|
| Open ports (quick scan); web, SMB, FTP modules already started | 1–8 s |
| SMB null/guest, enum4linux, anonymous FTP, headers, screenshots | < 1 min |
| `-sCV` service versions | 0:30 – 2:05 |
| Full TCP scan done (new ports get their modules immediately) | 3:30 – 7:40 |
| feroxbuster first pass done (or 10 min limit) | ~10 – 12 min |
| nikto done (15 min cap — the slowest step) | ~15 – 17 min |
| **Everything done** | **15 – 23 min** |

Can take longer: the feroxbuster fallback pass (+20 min, only when the first pass
finds nothing) and kerbrute against a reachable DC (up to 60 min).

For a faster finish, shorten the long caps (some scans may then be flagged INCOMPLETE):

```bash
NIKTO_MAXTIME=8m FEROX2_TIME_LIMIT=10m ./rafinha-scan.sh -f exam.txt
```


## Tuning

Set as environment variables:

| Variable | Default | |
|---|---|---|
| `FEROX_TIME_LIMIT` | `10m` | first feroxbuster pass |
| `FEROX2_TIME_LIMIT` | `20m` | fallback pass |
| `FEROX_THREADS` | `50` | |
| `NIKTO_MAXTIME` | `15m` | |
| `KERBRUTE_TIMEOUT` | `60m` | |
| `WL_DIR_SMALL` | `dirb/common.txt` | first pass wordlist |
| `WL_DIR_BIG` | `seclists/…/raft-medium-directories.txt` | fallback wordlist |
| `WL_SNMP` | `seclists/…/common-snmp-community-strings.txt` | |
| `WL_KERB` | `seclists/…/xato-net-10-million-usernames.txt` | |

Ports that are never probed for HTTP are listed in `NONWEB_PORTS` at the top of the script.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `skip <ip> — not routed through the VPN/pivot` | VPN down, or no route to that subnet yet. `ip route`; add the route or use `--force` |
| `<ip> is already being scanned by another rafinha-scan` | Another run holds the host's lock. If none is running: `fuser -v scans/<ip>/.lock` |
| `AD: domain unknown — skipping kerbrute/AS-REP` | Domain not auto-detected. Re-run with `-d corp.local` (the module retries on resume) |
| `not installed (those steps will be skipped): …` | Install the listed tools; already-finished work is not repeated on the next run |
| Summary shows `INCOMPLETE` | A tool hit its time limit; see its `*.TIMEOUT.txt` or `rafinha.log` and re-run by hand |
| No UDP results | Needs root / sudo; check `nmap/UDP_*.nmap`. Most Windows hosts show nothing open on UDP |
| Want to start a host over | `rafinha-scan --fresh <ip>` |


