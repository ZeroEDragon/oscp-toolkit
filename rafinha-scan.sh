#!/usr/bin/env bash
# =============================================================================
#  rafinha-scan — event-driven, resumable recon for OSCP labs / exam
#
#  * Nmap phases run in order (quick → -sCV → full TCP → UDP → vulns).
#  * Every open port is acted on THE MOMENT nmap reports it, so web fuzzing on
#    :80 starts while the quick scan is still running.
#  * Each service module takes a lock per ip[:port] / vhost:port, so nothing is
#    scanned twice — not in a later phase, and not in a later run.
#  * Web: every FQDN in /etc/hosts that points at the target is tried; a vhost
#    that serves a different page than the bare IP gets its own full web scan.
#  * Resumable: re-running picks up where it stopped (finished nmap phases and
#    finished modules are skipped). `rafinha-scan new.box.htb` on an already
#    scanned box only runs the new vhost and folds it into the summary.
#
#  Layout:
#    scans/<ip>/nmap/                       all nmap output
#    scans/<ip>/webfuzz/                    feroxbuster (+ *.TIMEOUT.txt if a limit was hit)
#    scans/<ip>/recon/                      every other service tool
#    scans/<ip>/print-of-web-page-<port>.png         screenshot (IP)
#    scans/<ip>/print-of-web-page-<vhost>-<port>.png screenshot (vhost)
#    scans/<ip>/summary.txt | summary.xml   per host
#    scans/summary.txt | summary.xml        every host in scans/
#    scans/<ip>/rafinha.log                 timeline of what ran
# =============================================================================

VERSION="2.1"

# ----------------------------- tunables --------------------------------------
WL_DIR_SMALL=${WL_DIR_SMALL:-/usr/share/wordlists/dirb/common.txt}
WL_DIR_BIG=${WL_DIR_BIG:-/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt}
WL_SNMP=${WL_SNMP:-/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt}
WL_KERB=${WL_KERB:-/usr/share/seclists/Usernames/xato-net-10-million-usernames.txt}
WL_SMTP_CANDIDATES=(
  /usr/share/wordlists/metasploit/unix_users.txt
  /usr/share/metasploit-framework/data/wordlists/unix_users.txt
  /usr/share/seclists/Usernames/Names/names.txt
)
FEROX_THREADS=${FEROX_THREADS:-50}
FEROX_TIME_LIMIT=${FEROX_TIME_LIMIT:-10m}        # first pass (common.txt, depth 2, extensions)
FEROX2_TIME_LIMIT=${FEROX2_TIME_LIMIT:-20m}       # fallback pass (raft-medium, depth 1)
NIKTO_MAXTIME=${NIKTO_MAXTIME:-15m}
KERBRUTE_TIMEOUT=${KERBRUTE_TIMEOUT:-60m}        # xato-10M is huge; this caps it
# ports never probed for HTTP when discovered (nmap -sV can still override,
# except for WinRM/HTTPAPI ports which are always skipped)
NONWEB_PORTS=" 21 22 23 25 53 88 110 111 135 137 139 143 389 445 464 465 587 593 636 993 995 1433 1521 2049 3268 3269 3306 3389 5432 5900 5985 5986 47001 "
WINRM_PORTS=" 5985 5986 47001 "

# ----------------------------- colours / logging -----------------------------
if [[ -t 1 ]]; then
  R=$'\e[31m' G=$'\e[32m' Y=$'\e[33m' B=$'\e[34m' M=$'\e[35m' C=$'\e[36m' W=$'\e[1m' N=$'\e[0m'
else
  R='' G='' Y='' B='' M='' C='' W='' N=''
fi

ip=""; HDIR=""     # set per host (each host runs in its own subshell)

_log() { # colour tag message...
  local col=$1 tag=$2; shift 2
  local ts; ts=$(date +%T)
  printf '%s %s%-4s%s %s[%s]%s %s\n' "$ts" "$col" "$tag" "$N" "$C" "${ip:-*}" "$N" "$*"
  [[ -n $HDIR && -d $HDIR ]] && printf '%s %-4s %s\n' "$ts" "$tag" "$*" >> "$HDIR/rafinha.log"
  return 0
}
info()  { _log "$B" "[*]" "$@"; }
ok()    { _log "$G" "[+]" "$@"; }
warn()  { _log "$Y" "[!]" "$@"; }
err()   { _log "$R" "[-]" "$@"; }
phase() { _log "$M$W" "[#]" "$W$*$N"; }

have() { command -v "$1" >/dev/null 2>&1; }
pick_bin() { local b; for b in "$@"; do have "$b" && { echo "$b"; return 0; }; done; return 1; }
to_secs() { local n=${1%[smhd]}; case $1 in *h) echo $((n*3600));; *m) echo $((n*60));; *d) echo $((n*86400));; *) echo "$n";; esac; }

# ----------------------------- per-host state --------------------------------
#  .state/mods/<key>/       module claimed this run   (+ /done when it finished)
#  .state/phase_<name>      nmap phase finished
#  .state/webports/<port>   http | https | none
#  .state/webinfo/<l>_<p>   root-page fingerprint of a web target
#  .state/timeouts/<name>   a tool hit its time limit (removed when it later succeeds)
ST()         { echo "$HDIR/.state"; }
claim()      { mkdir "$(ST)/mods/$1" 2>/dev/null; }
mark_done()  { touch "$(ST)/mods/$1/done" 2>/dev/null; }
is_done()    { [[ -e "$(ST)/mods/$1/done" ]]; }
phase_done() { [[ -e "$(ST)/phase_$1" ]]; }
mark_phase() { touch "$(ST)/phase_$1"; }
wait_phase() { local n=0; while ! phase_done "$1" && (( n < $2 )); do sleep 5; n=$((n+5)); done; }
nmap_ok()    { grep -q '^# Nmap done' "$1" 2>/dev/null; }

# run <timeout> <capture-file|/dev/null> <cmd...>
#   stdin is /dev/null (no background job may ever block on the tty),
#   stdout+stderr go to the capture file, a header line records the command.
#   A time-limit hit is recorded in .state/timeouts and shows up in the summary.
run() {
  local to=$1 out=$2; shift 2
  local name a prev=""
  if [[ $out == /dev/null ]]; then
    name="$1"
    for a in "$@"; do [[ $prev == -o || $prev == -oN || $prev == -oA ]] && name=$(basename "$a"); prev=$a; done
  else
    name=$(basename "$out")
  fi
  if ! have "$1"; then warn "skip $name — '$1' not installed"; return 127; fi
  info "start  $name"
  local rc
  if [[ $out == /dev/null ]]; then
    timeout -k 15 "$to" "$@" </dev/null >/dev/null 2>&1; rc=$?
  else
    { printf '# %s  ' "$(date '+%F %T')"; printf '%q ' "$@"; printf '\n\n'; } > "$out"
    timeout -k 15 "$to" "$@" </dev/null >> "$out" 2>&1; rc=$?
  fi
  case $rc in
    0)   ok   "done   $name" ;;
    124) warn "done   $name — ${R}hit the ${to} time limit, output is incomplete${N}" ;;
    *)   info "done   $name (rc=$rc)" ;;
  esac
  if (( rc == 124 )); then
    printf '%s\t%s\t%s\n' "$(date '+%F %T')" "$to" "$(printf '%q ' "$@")" > "$(ST)/timeouts/$name"
  else
    rm -f "$(ST)/timeouts/$name"
  fi
  return $rc
}

subnet24() { [[ $ip =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+$ ]] && echo "${BASH_REMATCH[1]}.0/24"; }

# open ports out of an nmap -oN file: ports_from <file> <tcp|udp>
ports_from() {
  [[ -f $1 ]] || return 0
  awk -v p="$2" '$1 ~ "^[0-9]+/"p"$" && $2=="open" {split($1,a,"/"); print a[1]}' "$1" | sort -nu | paste -sd, -
}

# ----------------------------- domain / base DN ------------------------------
get_base_dn() {
  local f; f="$(ST)/base_dn"
  [[ -s $f ]] && { cat "$f"; return; }
  have ldapsearch || return 0
  local b
  b=$(timeout 20 ldapsearch -x -H "ldap://$ip" -s base namingcontexts defaultNamingContext </dev/null 2>/dev/null \
      | awk -F': ' '/^defaultNamingContext:/{d=$2} /^namingContexts: [Dd][Cc]=/{if(!n)n=$2} END{print (d?d:n)}')
  [[ -n $b ]] && echo "$b" > "$f"
  echo "$b"
}

get_domain() {
  [[ -n $DOMAIN ]] && { echo "$DOMAIN"; return; }
  local f; f="$(ST)/domain"
  [[ -s $f ]] && { cat "$f"; return; }
  local d=""
  local b; b=$(get_base_dn)
  [[ -n $b ]] && d=$(sed -E 's/[Dd][Cc]=//g; s/,/./g' <<<"$b")
  if [[ -z $d ]] && have nxc; then
    d=$(timeout 40 nxc smb "$ip" </dev/null 2>/dev/null | grep -oP '\(domain:\K[^)]+' | head -1)
    [[ $d == *.* ]] || d=""
  fi
  if [[ -z $d ]]; then
    d=$(cat "$HDIR"/nmap/*.nmap 2>/dev/null \
        | grep -oP '(DNS_Domain_Name: |Domain name: |\(Domain: )\K[A-Za-z0-9.-]+' \
        | sed -E 's/0?\.$//' | grep '\.' | head -1)
  fi
  d=${d,,}
  [[ -n $d ]] && echo "$d" > "$f"
  echo "$d"
}

# try now; if unknown, wait for the -sCV phase (it may reveal it) and retry
get_domain_wait() {
  local d; d=$(get_domain)
  if [[ -z $d ]]; then wait_phase script_over 7200; d=$(get_domain); fi
  echo "$d"
}

# ----------------------------- HTTP helpers ----------------------------------
probe_http() { # port → prints https|http|nothing
  local p=$1 code
  code=$(curl -sk -m 7 -o /dev/null -w '%{http_code}' "https://$ip:$p/" </dev/null 2>/dev/null)
  [[ -n $code && $code != 000 ]] && { echo https; return; }
  code=$(curl -s -m 7 -o /dev/null -w '%{http_code}' "http://$ip:$p/" </dev/null 2>/dev/null)
  [[ -n $code && $code != 000 ]] && echo http
}

# fingerprint <url> → line1 "code size redirect_url bodyhash", line2 "<title>"
#   bodyhash = md5 of the body with the requested host name masked out, because
#   many servers (IIS "Object moved", Apache redirects) echo the Host into the page
fingerprint() {
  local tmp meta title hash host; tmp=$(mktemp)
  host=${1#*://}; host=${host%%[:/]*}
  meta=$(curl -sk -m 10 -o "$tmp" -w '%{http_code} %{size_download} %{redirect_url}' "$1" </dev/null 2>/dev/null)
  title=$(grep -oiP '<title[^>]*>\K[^<]{0,150}' "$tmp" 2>/dev/null | head -1 | tr -d '\t\r\n')
  hash=$(HOST="$host" python3 -I -c '
import os, sys, re, hashlib
d = sys.stdin.buffer.read().replace(os.environ["HOST"].encode(), b"HOST")
# CSRF tokens / viewstate / nonces change on every request
d = re.sub(rb"""(value|content|nonce)=(["\x27])[A-Za-z0-9+/=_.:-]{16,}\2""", rb"\1=X", d)
print(hashlib.md5(d).hexdigest()[:16])' < "$tmp" 2>/dev/null)
  rm -f "$tmp"
  local code size loc; read -r code size loc <<<"${meta:-000 0}"
  printf '%s %s %s %s\n%s\n' "$code" "$size" "${loc:--}" "${hash:-nohash}" "$title"
}
# comparable key of a fingerprint: status, masked-body hash, redirect with host masked
fp_key() { # fp-line1 hostlabel
  local code size loc hash; read -r code size loc hash <<<"$1"
  echo "$code|$hash|${loc//$2/HOST}"
}

# fp_claim <label> <port> <fp-line1> → prints the label that owns this page
# (first one wins; the IP is always registered first, see web_port)
fp_claim() {
  local k d; k=$(fp_key "$3" "$1" | md5sum | cut -c1-16); d="$(ST)/webfp/${2}_$k"
  if mkdir "$d" 2>/dev/null; then echo "$1" > "$d/owner"; echo "$1"
  else sleep 0.3; cat "$d/owner" 2>/dev/null || echo "?"; fi
}

# FQDNs that point at this IP: /etc/hosts (re-read every time, so names you add
# mid-run are picked up) + names given on the command line
vhosts_for_ip() {
  { awk -v ip="$ip" '{sub(/#.*/,"")} $1==ip {for(i=2;i<=NF;i++) print tolower($i)}' /etc/hosts 2>/dev/null
    cat "$HDIR/vhosts.txt" 2>/dev/null
  } | grep -vxE 'localhost(\..*)?|ip6-.*|' | awk -v ip="$ip" '$0!=ip && !s[$0]++'
}

screenshot() { # url outfile
  local url=$1 out=$2 b tmp
  for b in chromium chromium-browser google-chrome google-chrome-stable; do
    have "$b" || continue
    tmp=$(mktemp -d)
    timeout -k 5 45 "$b" --headless --no-sandbox --disable-gpu --disable-dev-shm-usage \
      --ignore-certificate-errors --hide-scrollbars --window-size=1366,900 \
      --user-data-dir="$tmp" --screenshot="$out" "$url" </dev/null >/dev/null 2>&1
    rm -rf "$tmp"
    [[ -s $out ]] && { ok "screenshot $(basename "$out")"; return 0; }
  done
  if have cutycapt; then
    timeout 45 cutycapt --url="$url" --out="$out" --insecure --max-wait=30000 </dev/null >/dev/null 2>&1
    [[ -s $out ]] && { ok "screenshot $(basename "$out")"; return 0; }
  fi
  if have gowitness; then  # v3 syntax, then v2
    local d; d=$(mktemp -d)
    timeout 60 gowitness scan single -u "$url" -s "$d" </dev/null >/dev/null 2>&1 \
      || timeout 60 gowitness single "$url" -P "$d" </dev/null >/dev/null 2>&1
    local png; png=$(find "$d" -name '*.png' -print -quit)
    [[ -n $png ]] && mv "$png" "$out"
    rm -rf "$d"
    [[ -s $out ]] && { ok "screenshot $(basename "$out")"; return 0; }
  fi
  warn "no screenshot for $url (install chromium or cutycapt)"
}

pick_exts() { # files... → extension list for feroxbuster
  local blob; blob=$(cat "$@" 2>/dev/null)
  local e="txt,html"
  grep -qiE 'php'                               <<<"$blob" && e+=",php"
  grep -qiE 'asp\.net|microsoft-iis|aspx'       <<<"$blob" && e+=",asp,aspx"
  grep -qiE 'tomcat|jsp|jetty|servlet|coyote'   <<<"$blob" && e+=",jsp"
  [[ $e == "txt,html" ]] && e+=",php"           # OSCP default guess
  echo "$e"
}

# lc_wordlist <file> → path of a lowercased, de-duplicated copy (cached per host)
lc_wordlist() {
  [[ -f $1 ]] || { echo "$1"; return; }
  local out; out="$(ST)/wl_lc_$(basename "$1")"
  [[ -s $out ]] || { tr '[:upper:]' '[:lower:]' < "$1" | awk '!s[$0]++' > "$out.$$" && mv "$out.$$" "$out"; }
  echo "$out"
}

# ferox_run <url> <wordlist> <time-limit> <outfile> [extra feroxbuster args...]
#   follows redirects (-r). If the time limit is hit, <out>.TIMEOUT.txt is written
#   next to the results and the summary flags the scan as INCOMPLETE.
ferox_run() {
  local url=$1 wl=$2 lim=$3 out=$4; shift 4
  local marker="${out%.txt}.TIMEOUT.txt"
  have feroxbuster || { warn "skip $(basename "$out") — 'feroxbuster' not installed"; return 127; }
  [[ -f $wl ]] || { warn "skip $(basename "$out") — wordlist missing: $wl"; return 1; }
  rm -f "$out" "$marker"
  local secs t0=$SECONDS rc; secs=$(to_secs "$lim")
  run "$((secs + 90))s" /dev/null feroxbuster -u "$url" -w "$wl" "$@" -t "$FEROX_THREADS" -k -r \
      --no-state -q --time-limit "$lim" -o "$out"
  rc=$?
  if (( rc == 124 || SECONDS - t0 >= secs - 3 )); then
    local n; n=$(grep -cE '^([0-35-9][0-9]{2}|4(0[0-35-9]|[1-9][0-9]))[[:space:]]' "$out" 2>/dev/null)
    cat > "$marker" <<EOF
!!! feroxbuster did NOT finish — stopped by its ${lim} time limit
date      : $(date '+%F %T')
url       : $url
wordlist  : $wl
options   : $*
partial   : $(basename "$out") (${n:-0} results so far)

Likely causes: deep recursion, wildcard / soft-404 responses, a slow or rate-limiting server.
Re-run by hand with tighter options, e.g.:
  feroxbuster -u '$url' -w '$wl' -d 1 -k -r --filter-size <SIZE> -o '$out.manual'
EOF
    echo "# !!! INCOMPLETE — time limit (${lim}) hit, see $(basename "$marker")" >> "$out"
    printf '%s\t%s\t%s\n' "$(date '+%F %T')" "$lim" "feroxbuster $url ($(basename "$out"))" > "$(ST)/timeouts/$(basename "$out")"
    warn "${R}ferox $url hit the $lim time limit — INCOMPLETE${N} → webfuzz/$(basename "$marker")"
  fi
  return $rc
}

# ============================== service modules ==============================
# All modules: run in background, claim a lock first, mark_done when finished
# (a module that returns without mark_done is retried on the next run).

# a web port was found: decide scheme, then fan out to the IP and every vhost
web_port() { # port [scheme-hint-from-nmap]
  local port=$1 scheme=$2 sf; sf="$(ST)/webports/$1"
  local saved; saved=$(cat "$sf" 2>/dev/null)
  if [[ -n $saved && $saved != none ]]; then
    scheme=$saved
  elif [[ -n $scheme ]]; then
    [[ $WINRM_PORTS == *" $port "* ]] && return 0
  else
    [[ $saved == none || $NONWEB_PORTS == *" $port "* ]] && return 0
    scheme=$(probe_http "$port")
    [[ -z $scheme ]] && { echo none > "$sf"; return 0; }
  fi
  echo "$scheme" > "$sf"
  local label fp
  fp=$(fingerprint "$scheme://$ip:$port"); fp_claim "$ip" "$port" "${fp%%$'\n'*}" >/dev/null
  for label in "$ip" $(vhosts_for_ip); do web_target "$label" "$port" "$scheme" & done
  wait
}

web_record() { # label port scheme url status fp
  local f="$HDIR/web_targets.tsv"
  printf '%s\n' "$6" > "$(ST)/webinfo/${1}_${2}"
  grep -qP "^\Q$1\E\t$2\t" "$f" 2>/dev/null || printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" >> "$f"
}

# a hostname showed up (redirect, nmap http-title, ...)
note_hostname() { # name port
  local name=${1,,} port=$2
  [[ -z $name || $name =~ ^[0-9.]+$ || $name == "$ip" ]] && return 0
  local f="$HDIR/discovered_hostnames.txt"
  grep -qxF "$name" "$f" 2>/dev/null || echo "$name" >> "$f"
  local res; res=$(getent ahostsv4 "$name" 2>/dev/null | awk 'NR==1{print $1}')
  if [[ $res == "$ip" ]]; then
    local sf s
    for sf in "$(ST)"/webports/*; do
      [[ -f $sf ]] || continue; s=$(<"$sf"); [[ $s == none ]] && continue
      web_target "$name" "${sf##*/}" "$s" &
    done
  elif claim "hint_$name"; then
    warn "${W}$ip:$port points to '$name'${N} (not resolvable to $ip) — add it and scan it:"
    warn "    echo '$ip $name' | sudo tee -a /etc/hosts && rafinha-scan $name"
  fi
}

web_target() { # label(ip|vhost) port scheme
  local label=$1 port=$2 scheme=$3 key="web_${1}_${2}"
  [[ -e "$(ST)/mods/$key" ]] && return 0          # done, or running right now
  local url="$scheme://$label:$port" fp line1
  fp=$(fingerprint "$url"); line1=${fp%%$'\n'*}

  if [[ $label != "$ip" ]]; then
    if [[ ${line1%% *} == 000 ]]; then warn "vhost $url did not answer — skipped"; return 0; fi
    if (( ! ALL_VHOSTS )); then
      local owner; owner=$(fp_claim "$label" "$port" "$line1")
      if [[ $owner != "$label" ]]; then
        claim "$key" || return 0
        info "vhost $url serves the same page as $owner:$port — not fuzzing it again (--all-vhosts forces it)"
        web_record "$label" "$port" "$scheme" "$url" "same-as:$owner" "$fp"
        mark_done "$key"; return 0
      fi
    fi
  fi
  claim "$key" || return 0
  web_record "$label" "$port" "$scheme" "$url" scanned "$fp"
  ok "${W}WEB${N} $url — starting web scans$([[ $label != "$ip" ]] && echo " (vhost)")"

  local loc; read -r _ _ loc _ <<<"$line1"; [[ $loc == - ]] && loc=""
  [[ $loc =~ ^https?://([^/:]+) && ${BASH_REMATCH[1],,} != "${label,,}" ]] && note_hostname "${BASH_REMATCH[1]}" "$port"

  local t="${label}_${port}" rd="$HDIR/recon" fd="$HDIR/webfuzz"
  local shot="$HDIR/print-of-web-page-$port.png"
  [[ $label != "$ip" ]] && shot="$HDIR/print-of-web-page-$label-$port.png"

  run 3m "$rd/whatweb_$t.txt" whatweb -a3 --color=never "$url"
  run 1m "$rd/headers_$t.txt" curl -skI "$url"
  screenshot "$url" "$shot" &

  local cms
  for cms in $(grep -oiE 'wordpress|joomla|drupal' "$rd/whatweb_$t.txt" 2>/dev/null | tr 'A-Z' 'a-z' | sort -u); do
    mod_cms "$label" "$port" "$cms" "$scheme" &
  done

  if [[ $scheme == https ]]; then
    [[ $label == "$ip" ]] && run 3m "$rd/sslscan_$t.txt" sslscan --no-colour "$ip:$port" &
    run 20m "$rd/nikto_$t.txt" nikto -host "$url" -ssl -maxtime "$NIKTO_MAXTIME" -nointeractive -ask no &
  else
    run 20m "$rd/nikto_$t.txt" nikto -host "$url" -maxtime "$NIKTO_MAXTIME" -nointeractive -ask no &
  fi

  local exts; exts=$(pick_exts "$rd/whatweb_$t.txt" "$rd/headers_$t.txt")
  info "ferox $url (exts: $exts, limit $FEROX_TIME_LIMIT)"
  # Windows paths are case-insensitive: /CMS, /cms and /Cms are one page, and
  # recursing into each copy blows the time limit. Use a lowercased wordlist there.
  local wl1=$WL_DIR_SMALL wl2=$WL_DIR_BIG
  if grep -qiE 'microsoft-iis|win(32|64)|asp\.net' "$rd/headers_$t.txt" "$rd/whatweb_$t.txt" 2>/dev/null \
     || grep -qE '^Service Info: .*OS: Windows' "$HDIR/nmap/Script_${ip}.nmap" 2>/dev/null; then
    wl1=$(lc_wordlist "$WL_DIR_SMALL"); wl2=$(lc_wordlist "$WL_DIR_BIG")
    info "Windows web server on $url — using case-insensitive (lowercased) wordlists"
  fi
  ferox_run "$url" "$wl1" "$FEROX_TIME_LIMIT" "$fd/ferox_$t.txt" -x "$exts" -d 2 --smart
  local hits; hits=$(grep -cE '^([0-35-9][0-9]{2}|4(0[0-35-9]|[1-9][0-9]))[[:space:]]' "$fd/ferox_$t.txt" 2>/dev/null); hits=${hits:-0}
  if (( hits == 0 )) && have feroxbuster; then
    warn "ferox found nothing on $url — retrying with raft-medium, depth 1"
    ferox_run "$url" "$wl2" "$FEROX2_TIME_LIMIT" "$fd/ferox2_$t.txt" -d 1
    hits=$(grep -cE '^([0-35-9][0-9]{2}|4(0[0-35-9]|[1-9][0-9]))[[:space:]]' "$fd/ferox2_$t.txt" 2>/dev/null)
  fi
  have feroxbuster && ok "ferox $url → ${hits:-0} hits"
  wait
  mark_done "$key"
}

mod_cms() { # label port cms [scheme]
  local label=$1 port=$2 cms=$3 scheme=$4 key="cms_${3}_${1}_${2}"
  claim "$key" || return 0
  [[ -z $scheme ]] && scheme=$(cat "$(ST)/webports/$port" 2>/dev/null)
  [[ -z $scheme || $scheme == none ]] && scheme=$(probe_http "$port")
  local url="${scheme:-http}://$label:$port" t="${label}_${port}" rd="$HDIR/recon"
  ok "${W}CMS${N} $cms on $url"
  case $cms in
    wordpress) run 30m "$rd/wpscan_$t.txt" wpscan --url "$url" -e ap,u --disable-tls-checks --random-user-agent --no-banner ;;
    joomla)    run 20m "$rd/joomscan_$t.txt" joomscan --url "$url" ;;
    drupal)    run 20m "$rd/droopescan_$t.txt" droopescan scan drupal -u "$url" ;;
  esac
  mark_done "$key"
}

mod_smtp() { # port
  local port=$1
  claim "smtp_$port" || return 0
  ok "${W}SMTP${N} $port"
  local wl f; for f in "${WL_SMTP_CANDIDATES[@]}"; do [[ -f $f ]] && { wl=$f; break; }; done
  [[ -z $wl ]] && { warn "no SMTP user wordlist found"; return; }
  run 20m "$HDIR/recon/smtp_user_enum_${ip}.txt" smtp-user-enum -M VRFY -U "$wl" -t "$ip" -p "$port"
  mark_done "smtp_$port"
}

mod_dns() {
  claim dns || return 0
  ok "${W}DNS${N} 53"
  local rd="$HDIR/recon" sn; sn=$(subnet24)
  run 2m "$rd/dig_${ip}.txt" dig -x "$ip" @"$ip"
  [[ -n $sn ]] && run 10m "$rd/dnsrecon_${ip}.txt" dnsrecon -r "$sn" -n "$ip"
  run 10m "$rd/dnsrecon-local_${ip}.txt" dnsrecon -r 127.0.0.0/24 -n "$ip"
  local dom; dom=$(get_domain_wait)
  if [[ -z $dom ]]; then warn "DNS: domain unknown — skipped zone transfer (pass -d <domain>)"; return; fi
  run 2m "$rd/hostname_${ip}.txt" host -l "$dom" "$ip"     # zone transfer (domain, then server)
  mark_done dns
}

mod_smb() {
  claim smb || return 0
  ok "${W}SMB${N} 139/445"
  local rd="$HDIR/recon"
  run 15m /dev/null nmap -Pn -p445 --script vuln -oN "$rd/SMB_vulns_${ip}.txt" "$ip" &
  run 15m "$rd/enum4linux_${ip}.txt" enum4linux-ng -A "$ip" &
  local who u
  for who in null guest; do
    [[ $who == null ]] && u='' || u='guest'
    run 2m "$rd/nxc_${who}_${ip}.txt" nxc smb "$ip" -u "$u" -p '' --shares
    # share listing often times out while the other SMB tools hammer the host
    if grep -qiE 'timed out|Error enumerating shares' "$rd/nxc_${who}_${ip}.txt" 2>/dev/null; then
      info "nxc $who share listing failed — retrying once"
      sleep 10
      run 2m "$rd/nxc_${who}_${ip}.txt" nxc smb "$ip" -u "$u" -p '' --shares
    fi
  done
  run 3m "$rd/smbmap_${ip}.txt"    smbmap -H "$ip"
  run 2m "$rd/smbclient_${ip}.txt" smbclient -N -L "//$ip/"
  wait
  mark_done smb
}

mod_ldap() {
  claim ldap || return 0
  ok "${W}LDAP${N} 389"
  local rd="$HDIR/recon"
  run 2m "$rd/ldapsearch_${ip}.txt" ldapsearch -x -H "ldap://$ip" -s base namingcontexts
  local base; base=$(get_base_dn)
  if [[ -z $base ]]; then warn "LDAP: no naming context — skipping base-DN dumps"; mark_done ldap; return; fi
  info "LDAP base DN: $base"
  run 5m "$rd/ldapsearch_DC_${ip}.txt" ldapsearch -x -H "ldap://$ip" -b "$base"
  run 10m /dev/null nmap -Pn -p 389 --script ldap-search --script-args "ldap.base=\"$base\"" -oN "$rd/nmap_ldap_${ip}.txt" "$ip"
  mark_done ldap
}

asrep() { # users-file outfile
  local gnp; gnp=$(pick_bin impacket-GetNPUsers GetNPUsers.py) || { warn "skip asrep — impacket not installed"; return; }
  run 10m "$2" "$gnp" "$DOM_AD/" -no-pass -usersfile "$1" -dc-ip "$ip" -format hashcat
  if grep -q '\$krb5asrep\$' "$2" 2>/dev/null; then
    grep '\$krb5asrep\$' "$2" | sort -u -o "$HDIR/recon/asrep_hashes_${ip}.txt" - "$HDIR/recon/asrep_hashes_${ip}.txt" 2>/dev/null \
      || grep '\$krb5asrep\$' "$2" > "$HDIR/recon/asrep_hashes_${ip}.txt"
    ok "${W}${R}AS-REP ROASTABLE${N} user(s) — hashes in recon/asrep_hashes_${ip}.txt"
  fi
}

mod_ad() {
  claim ad || return 0
  ok "${W}KERBEROS${N} 88 — looks like a DC"
  local rd="$HDIR/recon" users="$HDIR/recon/users.txt"
  touch "$users"
  run 2m "$rd/rpc_users_${ip}.txt" rpcclient -U '' -N "$ip" -c enumdomusers
  grep -oP 'user:\[\K[^\]]+' "$rd/rpc_users_${ip}.txt" 2>/dev/null | cat - "$users" | sort -fu -o "$users"
  [[ -s $users ]] && ok "users so far: $(wc -l < "$users") → recon/users.txt"

  DOM_AD=$(get_domain_wait)
  if [[ -z $DOM_AD ]]; then warn "AD: domain unknown — skipping kerbrute/AS-REP (re-run with -d <domain>)"; return; fi
  ok "AD domain: $DOM_AD"

  [[ -s $users ]] && asrep "$users" "$rd/asrep_${ip}.txt"

  if [[ -f $WL_KERB ]]; then
    run "$KERBRUTE_TIMEOUT" "$rd/kerbrute_${ip}.txt" kerbrute userenum -d "$DOM_AD" --dc "$ip" "$WL_KERB"
    local before; before=$(wc -l < "$users")
    grep -oP 'VALID USERNAME:\s+\K[^@\s]+' "$rd/kerbrute_${ip}.txt" 2>/dev/null | cat - "$users" | sort -fu -o "$users"
    if (( $(wc -l < "$users") > before )); then
      ok "kerbrute added users ($(wc -l < "$users") total) — AS-REP on merged list"
      asrep "$users" "$rd/asrep_kerbrute_${ip}.txt"
    fi
  else
    warn "kerbrute wordlist missing: $WL_KERB"
  fi
  mark_done ad
}

mod_ftp() { # port
  local port=$1
  claim "ftp_$port" || return 0
  ok "${W}FTP${N} $port"
  run 2m "$HDIR/recon/ftp_anon_${ip}_${port}.txt" nxc ftp "$ip" --port "$port" -u anonymous -p '' --ls
  mark_done "ftp_$port"
}

mod_nfs() {
  claim nfs || return 0
  ok "${W}NFS/RPC${N}"
  run 2m "$HDIR/recon/nfs_${ip}.txt" showmount -e "$ip"
  mark_done nfs
}

mod_oracle() { # port
  local port=${1:-1521}
  claim "oracle_$port" || return 0
  ok "${W}ORACLE${N} $port"
  local rd="$HDIR/recon"
  run 30m "$rd/odat_sid_${ip}.txt" odat sidguesser -s "$ip" -p "$port"
  local sid; sid=$(grep -oP "'\K[A-Za-z0-9_$#]+(?=' is a valid SID)" "$rd/odat_sid_${ip}.txt" 2>/dev/null | head -1)
  sid=${sid:-XE}
  local acc="" f
  for f in /usr/share/odat/accounts/accounts-multiple.txt /opt/odat/accounts/accounts-multiple.txt; do [[ -f $f ]] && { acc=$f; break; }; done
  info "odat passwordguesser with SID $sid"
  if [[ -n $acc ]]; then
    run 45m "$rd/odat_pw_${ip}.txt" odat passwordguesser -s "$ip" -p "$port" -d "$sid" --accounts-file "$acc"
  else
    run 45m "$rd/odat_pw_${ip}.txt" odat passwordguesser -s "$ip" -p "$port" -d "$sid"
  fi
  mark_done "oracle_$port"
}

mod_snmp() {
  claim snmp || return 0
  ok "${W}SNMP${N} 161/udp"
  local rd="$HDIR/recon"
  if [[ -f $WL_SNMP ]]; then
    run 5m "$rd/onesixtyone_${ip}.txt" onesixtyone -c "$WL_SNMP" "$ip"
  else
    run 5m "$rd/onesixtyone_${ip}.txt" onesixtyone "$ip" public private manager
  fi
  local com; com=$(grep -oP "^${ip//./\\.} \[\K[^\]]+" "$rd/onesixtyone_${ip}.txt" 2>/dev/null | head -1)
  com=${com:-public}
  [[ $com != public ]] && ok "SNMP community found: ${W}$com${N}"
  run 10m "$rd/snmpcheck_${ip}.txt" snmp-check "$ip" -c "$com"
  run 15m "$rd/snmpwalk_${ip}.txt" snmpwalk -Os -c "$com" -v2c "$ip"
  run 5m "$rd/snmpwalk_extend_${ip}.txt" snmpwalk -Os -c "$com" -v2c "$ip" NET-SNMP-EXTEND-MIB::nsExtendObjects
  if grep -q 'Unknown Object Identifier\|Cannot find module' "$rd/snmpwalk_extend_${ip}.txt" 2>/dev/null; then
    run 5m "$rd/snmpwalk_extend_${ip}.txt" snmpwalk -Os -c "$com" -v2c "$ip" 1.3.6.1.4.1.8072.1.3.2
  fi
  mark_done snmp
}

# ============================== dispatchers ==================================
# called on every "Discovered open port" line — must return immediately
on_port() { # port proto
  local p=$1 proto=$2
  if [[ $proto == udp ]]; then
    case $p in
      161) mod_snmp & ;;
      53)  mod_dns & ;;
    esac
    return
  fi
  case $p in
    21)        mod_ftp "$p" & ;;
    25|587)    mod_smtp "$p" & ;;
    53)        mod_dns & ;;
    88)        mod_ad & ;;
    111|2049)  mod_nfs & ;;
    139|445)   mod_smb & ;;
    389|3268)  mod_ldap & ;;
    1521)      mod_oracle "$p" & ;;
  esac
  web_port "$p" &      # probes; does nothing unless it speaks HTTP(S)
}

# re-fire on_port for every open port in an existing nmap file (resume)
replay_ports() { # file proto
  local p
  for p in $(ports_from "$1" "$2" | tr , ' '); do on_port "$p" "$2"; done
}

# after an -sCV phase: map nmap service names (catches non-standard ports)
dispatch_services() { # nmap -oN file
  [[ -f $1 ]] || return 0
  local p proto svc
  while read -r p proto svc; do
    case $svc in
      ncacn_http*|tcpwrapped) ;;
      ssl/http*|https*)            web_port "$p" https & ;;
      *http*)                      web_port "$p" http & ;;
      ftp*|ssl/ftp*)               mod_ftp "$p" & ;;
      smtp*)                       mod_smtp "$p" & ;;
      domain*)                     mod_dns & ;;
      kerberos*)                   mod_ad & ;;
      ldap*)                       mod_ldap & ;;
      microsoft-ds*|netbios-ssn*)  mod_smb & ;;
      oracle*)                     mod_oracle "$p" & ;;
      nfs*|rpcbind*|mountd*)       mod_nfs & ;;
      snmp*)                       mod_snmp & ;;
    esac
  done < <(awk '$1 ~ /^[0-9]+\/(tcp|udp)$/ && $2=="open" {split($1,a,"/"); print a[1], a[2], $3}' "$1")

  # CMS via nmap http-generator
  local line cms
  while read -r p line; do
    cms=$(grep -oiE 'wordpress|joomla|drupal' <<<"$line" | head -1 | tr 'A-Z' 'a-z')
    [[ -n $cms ]] && mod_cms "$ip" "$p" "$cms" &
  done < <(awk '$1 ~ /^[0-9]+\/tcp$/ {split($1,a,"/"); port=a[1]} /http-generator:/ {print port, $0}' "$1")

  # hostnames nmap saw in redirects / certificates
  local host
  while read -r p host; do
    note_hostname "$host" "$p" &
  done < <(awk '$1 ~ /^[0-9]+\/tcp$/ {split($1,a,"/"); port=a[1]}
               match($0, /redirect to https?:\/\/[^\/: ]+/) { u=substr($0,RSTART,RLENGTH); sub(/.*:\/\//,"",u); print port, u }
               match($0, /commonName=[A-Za-z0-9.-]+\.[A-Za-z]+/) { u=substr($0,RSTART+11,RLENGTH-11); print port, u }' "$1" | sort -u)
}

# run nmap, react to each "Discovered open port" as it is printed
nmap_stream() { # nmap-cmd...
  local line
  while IFS= read -r line; do
    if [[ $line =~ ^Discovered\ open\ port\ ([0-9]+)/(tcp|udp) ]]; then
      on_port "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
    fi
  done < <("$@" </dev/null 2>&1)
}

fix_owner() { [[ -n $SUDO ]] && $SUDO chown "$(id -u):$(id -g)" "$@" 2>/dev/null; }

# ============================== host pipeline ================================
# another rafinha-scan already owns this host: only run the new vhost(s)
vhost_only() { # names...
  info "another rafinha-scan is working on $ip — only adding vhost(s): $*"
  local n sf s any=0
  for n; do
    for sf in "$(ST)"/webports/*; do
      [[ -f $sf ]] || continue; s=$(<"$sf"); [[ $s == none ]] && continue
      any=1; web_target "${n,,}" "${sf##*/}" "$s" &
    done
  done
  (( any )) || warn "no web ports known yet — the running scan will pick the vhost(s) up as it finds them"
  wait
  summarize
}

scan_host() { # ip [vhost names...]
  ip=$1; shift
  HDIR="$OUTROOT/$ip"
  mkdir -p "$HDIR"/{nmap,webfuzz,recon}
  local n
  for n; do grep -qxF "${n,,}" "$HDIR/vhosts.txt" 2>/dev/null || echo "${n,,}" >> "$HDIR/vhosts.txt"; done
  cd "$HDIR" || exit 1      # odat/joomscan/etc. drop files in cwd — keep them here

  if have flock; then
    exec 9>"$HDIR/.lock"
    if ! flock -n 9; then
      mkdir -p "$(ST)"/{mods,webports,webinfo,webfp,timeouts}
      if (( $# )); then vhost_only "$@"; else err "$ip is already being scanned by another rafinha-scan — skipping (if none is running: fuser -v $HDIR/.lock)"; fi
      return
    fi
  fi

  if (( FRESH )) && [[ -d $HDIR/.state ]]; then
    warn "--fresh: discarding previous progress for $ip"
    rm -rf "$HDIR/.state" "$HDIR/web_targets.tsv" "$HDIR/discovered_hostnames.txt" "$HDIR"/webfuzz/*.TIMEOUT.txt
  fi
  mkdir -p "$(ST)"/{mods,webports,webinfo,webfp,timeouts}
  # forget modules that never finished (interrupted run) so they run again
  local d; for d in "$(ST)"/mods/*/; do [[ -d $d && ! -e $d/done ]] && rm -rf "$d"; done
  rm -f "$(ST)/phase_script_over"

  local NM="$HDIR/nmap"
  if compgen -G "$(ST)/phase_*" >/dev/null; then
    phase "rafinha-scan v$VERSION → $HDIR  (RESUMING — finished work is skipped, --fresh to redo)"
  else
    phase "rafinha-scan v$VERSION → $HDIR"
  fi

  # 1. quick default-port scan (streamed)
  if phase_done quick; then
    info "Phase 1 — quick scan already done"
    replay_ports "$NM/Port_${ip}.nmap" tcp
  else
    phase "Phase 1 — quick scan"
    nmap_stream nmap -T4 --max-retries 1 --max-scan-delay 20 --open -Pn -v -oN "$NM/Port_${ip}.nmap" "$ip"
    nmap_ok "$NM/Port_${ip}.nmap" && mark_phase quick
  fi
  local qports; qports=$(ports_from "$NM/Port_${ip}.nmap" tcp)
  ok "quick scan open TCP: ${W}${qports:-none}${N}"

  # 2. script + version scan
  if [[ -n $qports ]]; then
    if phase_done script; then
      info "Phase 2 — -sCV already done"
    else
      phase "Phase 2 — -sCV on $qports"
      nmap -sCV -p"$qports" --open -Pn -oA "$NM/Script_${ip}" "$ip" </dev/null >/dev/null 2>&1
      nmap_ok "$NM/Script_${ip}.nmap" && mark_phase script
    fi
    dispatch_services "$NM/Script_${ip}.nmap"
  fi
  mark_phase script_over

  # 4. UDP runs alongside the full TCP scan (light: top 100)
  local udp_pid=""
  if (( DO_UDP )); then
    (
      if phase_done udp; then
        info "Phase 4 — UDP already done"
        replay_ports "$NM/UDP_${ip}.nmap" udp
      else
        phase "Phase 4 — UDP top 100 (parallel with full TCP)"
        nmap_stream $SUDO nmap -sU --top-ports 100 --max-retries 1 --open -Pn -v -oN "$NM/UDP_${ip}.nmap" "$ip"
        fix_owner "$NM/UDP_${ip}.nmap"
        nmap_ok "$NM/UDP_${ip}.nmap" && mark_phase udp
      fi
      local uports; uports=$(ports_from "$NM/UDP_${ip}.nmap" udp)
      ok "UDP open: ${W}${uports:-none}${N}"
      if [[ -n $uports ]]; then
        if ! phase_done udpextra; then
          $SUDO nmap -sU -sCV -p"$uports" --open -Pn -oA "$NM/UDP_Extra_${ip}" "$ip" </dev/null >/dev/null 2>&1
          fix_owner "$NM/UDP_Extra_${ip}".{nmap,xml,gnmap}
          nmap_ok "$NM/UDP_Extra_${ip}.nmap" && mark_phase udpextra
        fi
        dispatch_services "$NM/UDP_Extra_${ip}.nmap"
      fi
      wait
    ) &
    udp_pid=$!
  fi

  # 3. full TCP (streamed), then -sCV on the extra ports
  local allports=$qports
  if (( DO_FULL )); then
    if phase_done full; then
      info "Phase 3 — full TCP already done"
      replay_ports "$NM/Full_${ip}.nmap" tcp
    else
      phase "Phase 3 — full TCP"
      nmap_stream nmap -p- --max-retries 2 --max-rate 500 --max-scan-delay 20 -T4 -v --open -Pn -oN "$NM/Full_${ip}.nmap" "$ip"
      nmap_ok "$NM/Full_${ip}.nmap" && mark_phase full
    fi
    local fports; fports=$(ports_from "$NM/Full_${ip}.nmap" tcp)
    local extra; extra=$(comm -13 <(tr , '\n' <<<"$qports" | sort) <(tr , '\n' <<<"$fports" | sort) | sort -n | paste -sd, -)
    allports=$(printf '%s\n%s\n' "$qports" "$fports" | tr , '\n' | grep . | sort -nu | paste -sd, -)
    ok "full scan open TCP: ${W}${fports:-none}${N}  (new: ${extra:-none})"
    if [[ -n $extra ]]; then
      if ! phase_done fullextra; then
        phase "Phase 3b — -sCV on extra ports $extra"
        nmap -sCV -p"$extra" --open -Pn -oA "$NM/Full_Extra_${ip}" "$ip" </dev/null >/dev/null 2>&1
        nmap_ok "$NM/Full_Extra_${ip}.nmap" && mark_phase fullextra
      fi
      dispatch_services "$NM/Full_Extra_${ip}.nmap"
    fi
  fi

  # 5. vuln checks on every TCP port found — minus Windows dynamic RPC ports
  #    (msrpc on 49152+), which only slow the vuln scripts down
  local rpcdyn
  rpcdyn=$(cat "$NM/Script_${ip}.nmap" "$NM/Full_Extra_${ip}.nmap" 2>/dev/null \
           | awk '$1 ~ /^[0-9]+\/tcp$/ && $2=="open" && $3=="msrpc" {split($1,a,"/"); if (a[1]+0 >= 49152) print a[1]}' | sort -u)
  if [[ -n $rpcdyn ]]; then
    allports=$(tr , '\n' <<<"$allports" | grep -vxF -f <(echo "$rpcdyn") | paste -sd, -)
  fi
  if (( DO_VULN )) && [[ -n $allports ]]; then
    if phase_done vuln; then
      info "Phase 5 — vuln checks already done"
    else
      phase "Phase 5 — vuln checks on $allports"
      if have searchsploit; then
        local x
        : > "$NM/searchsploit_${ip}.txt"
        for x in "$NM/Script_${ip}.xml" "$NM/Full_Extra_${ip}.xml"; do
          [[ -f $x ]] && searchsploit --disable-colour --nmap "$x" </dev/null >> "$NM/searchsploit_${ip}.txt" 2>&1
        done
        ok "searchsploit → nmap/searchsploit_${ip}.txt"
      fi
      run 30m /dev/null nmap -sV --script vulners --script-args mincvss=7.0 -p"$allports" --open -Pn -oN "$NM/CVEs_${ip}.nmap" "$ip"
      run 60m /dev/null nmap -sV --script vuln -p"$allports" --open -Pn -oN "$NM/Vulns_${ip}.nmap" "$ip"
      nmap_ok "$NM/Vulns_${ip}.nmap" && mark_phase vuln
    fi
  fi

  [[ -n $udp_pid ]] && wait "$udp_pid"
  local nj; nj=$(jobs -rp | wc -l)
  (( nj )) && info "nmap finished — waiting on $nj service job(s)  (tail -f $HDIR/rafinha.log)"
  wait
  summarize
  phase "DONE — $HDIR/summary.txt"
}

summarize() {
  if ! have python3; then warn "python3 not found — summary.txt/xml not written"; return; fi
  py_summary "" "$HDIR" && { echo; cat "$HDIR/summary.txt"; echo; }
}

# ============================== summary (txt + xml) ==========================
# py_summary <root-or-empty> <hostdir>...   rebuilds everything from files on disk,
# so anything added later (new vhost, resumed scan) simply shows up.
py_summary() {
  python3 -I - "$@" <<'PY'
import sys, os, re, glob, datetime
import xml.etree.ElementTree as ET

ANSI = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]')
CTRL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
def clean(s): return CTRL.sub('', ANSI.sub('', s))
def read(p):
    try:
        with open(p, errors='replace') as f: return clean(f.read())
    except OSError: return ''
def rlines(p): return read(p).splitlines()
def uniq(seq):
    seen = set(); out = []
    for x in seq:
        if x not in seen: seen.add(x); out.append(x)
    return out

def etc_hosts(ip):
    out = []
    for l in read('/etc/hosts').splitlines():
        f = l.split('#', 1)[0].split()
        if len(f) > 1 and f[0] == ip: out += [x.lower() for x in f[1:]]
    return out

FEROX = re.compile(r'^(\d{3})\s+[A-Z]+\s+\S+\s+\S+\s+\S+\s+(\S+)(?:\s+=>\s+(\S+))?')
PORTLINE = re.compile(r'^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$')

def parse_host(hd):
    ip = os.path.basename(hd.rstrip('/'))
    nm, rd, wf, st = (os.path.join(hd, x) for x in ('nmap', 'recon', 'webfuzz', '.state'))
    H = {'ip': ip, 'dir': hd}

    # ---- ports
    ports = {}
    for x in ('Script', 'Full_Extra', 'UDP_Extra'):
        try: root = ET.parse(f'{nm}/{x}_{ip}.xml').getroot()
        except Exception: continue
        for port in root.iter('port'):
            s = port.find('state')
            if s is None or s.get('state') != 'open': continue
            k = (port.get('protocol'), int(port.get('portid')))
            svc = port.find('service')
            d = {'service': '', 'product': '', 'version': '', 'extrainfo': '', 'tunnel': ''}
            if svc is not None:
                d['service'] = svc.get('name', '')
                for a in ('product', 'version', 'extrainfo', 'tunnel'): d[a] = svc.get(a, '')
            d['scripts'] = {sc.get('id'): clean(sc.get('output', '')).strip() for sc in port.findall('script')}
            ports[k] = d
    for x in ('Port', 'Full', 'UDP'):
        for l in rlines(f'{nm}/{x}_{ip}.nmap'):
            m = PORTLINE.match(l)
            if m:
                ports.setdefault((m.group(2), int(m.group(1))),
                    {'service': m.group(3), 'product': '', 'version': '', 'extrainfo': '', 'tunnel': '', 'scripts': {}})
    H['ports'] = dict(sorted(ports.items()))
    H['domain'] = read(f'{st}/domain').strip()
    H['hostinfo'] = ''
    for p in sorted(glob.glob(f'{rd}/nxc_*.txt')):
        m = re.search(r'\[\*\]\s+(.*?\(name:([^)]*)\)\s+\(domain:([^)]*)\).*)$', read(p), re.M)
        if m:
            H['hostinfo'] = re.sub(r'\s+', ' ', m.group(1)).strip()
            if not H['domain'] and '.' in m.group(3): H['domain'] = m.group(3).lower()
            break
    H['phases'] = sorted(os.path.basename(p)[6:] for p in glob.glob(f'{st}/phase_*') if not p.endswith('script_over'))

    # ---- hostnames
    etc = etc_hosts(ip)
    names = []
    for n in etc: names.append((n, 'etc-hosts', True))
    for n in rlines(f'{hd}/vhosts.txt'):
        n = n.strip().lower()
        if n: names.append((n, 'cli', n in etc))
    for n in rlines(f'{hd}/discovered_hostnames.txt'):
        n = n.strip().lower()
        if n: names.append((n, 'discovered', n in etc))
    best = {}
    for n, src, ine in names:
        if re.match(r'^(localhost|ip6-)', n): continue
        best.setdefault(n, (src, ine))
    H['hostnames'] = [(n,) + v for n, v in best.items()]

    # ---- web targets
    web = []; seen = set()
    for l in rlines(f'{hd}/web_targets.tsv'):
        f = l.split('\t')
        if len(f) < 5 or (f[0], f[1]) in seen: continue
        seen.add((f[0], f[1]))
        label, port, scheme, url, status = f[:5]
        info = rlines(f'{st}/webinfo/{label}_{port}')
        code, size, loc = ((info[0].split(' ') if info else []) + ['', '', ''])[:3]
        if loc == '-': loc = ''
        title = info[1].strip() if len(info) > 1 else ''
        hits, incomplete = [], []
        for fname in (f'ferox_{label}_{port}.txt', f'ferox2_{label}_{port}.txt'):
            p = os.path.join(wf, fname)
            for l2 in rlines(p):
                m = FEROX.match(l2)
                if m and m.group(1) != '404': hits.append((m.group(1), m.group(2), m.group(3) or ''))
            if os.path.exists(p[:-4] + '.TIMEOUT.txt'): incomplete.append(fname)
        hits = list({h[1]: h for h in hits}.values())
        shot = f'print-of-web-page-{port}.png' if label == ip else f'print-of-web-page-{label}-{port}.png'
        web.append(dict(label=label, port=port, scheme=scheme, url=url, status=status, code=code,
                        size=size, location=loc, title=title, hits=hits, incomplete=incomplete,
                        screenshot=shot if os.path.exists(os.path.join(hd, shot)) else ''))
    H['web'] = web

    # ---- findings
    F = []
    def nmap_files(): return sorted(glob.glob(f'{nm}/*.nmap')) + sorted(glob.glob(f'{rd}/SMB_vulns_*.txt'))
    for p in nmap_files():
        port, script = 'host', None
        for l in rlines(p):
            m = re.match(r'^(\d+/(?:tcp|udp))\s', l)
            if m: port, script = m.group(1), None; continue
            if l.startswith('Host script results'): port, script = 'host', None; continue
            m = re.match(r'^\|[ _]([A-Za-z0-9][\w.-]*):', l)
            if m: script = m.group(1)
            if script and re.search(r'State: (LIKELY )?VULNERABLE', l):
                F.append(('vulnerable', f'{port} {script} ({os.path.basename(p)})'))
            if 'Anonymous FTP login allowed' in l:
                F.append(('ftp-anon', f'{port} nmap: Anonymous FTP login allowed'))
    cves = {}
    port = 'host'
    for l in rlines(f'{nm}/CVEs_{ip}.nmap'):
        m = re.match(r'^(\d+/(?:tcp|udp))\s', l)
        if m: port = m.group(1); continue
        for c, s in re.findall(r'\b(CVE-\d{4}-\d+)\s+(\d+(?:\.\d+)?)', l):
            cves[(port, c)] = max(float(s), cves.get((port, c), 0))
    H['cves'] = sorted(((p, c, s) for (p, c), s in cves.items()), key=lambda x: -x[2])
    NXC = re.compile(r'^\S+\s+\S+\s+\d+\s+\S+\s+')
    for p in sorted(glob.glob(f'{rd}/nxc_*.txt')):
        who = os.path.basename(p)[4:-4].split('_')[0]
        for l in rlines(p):
            body = NXC.sub('', l).strip()
            if '[+]' in l: F.append(('smb-login', f'{who} session: {body}'))
            m = re.match(r'^(\S+)\s+(READ,WRITE|READ|WRITE)\b', body)
            if m: F.append(('smb-share', f'{who}: {m.group(1)} {m.group(2)}'))
    DEFAULT_SHARES = {'ADMIN$', 'C$', 'IPC$', 'PRINT$', 'NETLOGON', 'SYSVOL'}
    for l in rlines(f'{rd}/smbclient_{ip}.txt'):
        m = re.match(r'^\s+(\S.*?)\s+(Disk|Printer)\s*(.*)$', l)
        if m and m.group(1).upper() not in DEFAULT_SHARES:
            F.append(('smb-share', f"anonymous listing (smbclient -N): {m.group(1)} {m.group(3).strip()}".strip()))
    for p in sorted(glob.glob(f'{rd}/ftp_anon_*.txt')):
        for l in rlines(p):
            if '[+]' in l: F.append(('ftp-anon', NXC.sub('', l).strip()))
    for l in rlines(f'{rd}/nfs_{ip}.txt'):
        if l.startswith('/'): F.append(('nfs-export', l.strip()))
    n = sum('$krb5asrep$' in l for l in rlines(f'{rd}/asrep_hashes_{ip}.txt'))
    if n: F.append(('asrep', f'{n} AS-REP hash(es) in recon/asrep_hashes_{ip}.txt (hashcat -m 18200)'))
    for c in uniq(re.findall(rf'^{re.escape(ip)} \[([^\]]+)\]', read(f'{rd}/onesixtyone_{ip}.txt'), re.M)):
        F.append(('snmp-community', c))
    n = sum(' exists' in l for l in rlines(f'{rd}/smtp_user_enum_{ip}.txt'))
    if n: F.append(('smtp-users', f'{n} valid user(s) — recon/smtp_user_enum_{ip}.txt'))
    n = sum(' | ' in l and 'Exploit Title' not in l and not l.startswith('-') for l in rlines(f'{nm}/searchsploit_{ip}.txt'))
    if n: F.append(('searchsploit', f'{n} matches (noisy: generic terms like "Windows RPC" match too) — nmap/searchsploit_{ip}.txt'))
    H['findings'] = uniq(F)
    H['users'] = [u.strip() for u in rlines(f'{rd}/users.txt') if u.strip()]

    # ---- incomplete scans
    inc = []
    for p in sorted(glob.glob(f'{st}/timeouts/*')):
        f = (read(p).strip().split('\t') + ['', '', ''])[:3]
        inc.append(dict(name=os.path.basename(p), date=f[0], limit=f[1], command=f[2]))
    H['incomplete'] = inc
    return H

def svc_str(d):
    s = d['service'] if not d['tunnel'] else f"{d['tunnel']}/{d['service']}"
    return s, ' '.join(x for x in (d['product'], d['version'], d['extrainfo']) if x)

def to_txt(H):
    o = []; ip = H['ip']
    o.append(f"rafinha-scan summary — {ip} — {datetime.datetime.now():%F %T}")
    o.append('=' * 66)
    if H['incomplete']:
        o.append('!!! INCOMPLETE SCANS (hit a time limit — re-run by hand) !!!')
        for i in H['incomplete']: o.append(f"  {i['name']:<40} limit {i['limit']:<5} {i['date']}")
        o.append('')
    tcp = [str(p) for (pr, p) in H['ports'] if pr == 'tcp']
    udp = [str(p) for (pr, p) in H['ports'] if pr == 'udp']
    o.append(f"TCP open : {','.join(tcp) or 'none'}")
    o.append(f"UDP open : {','.join(udp) or 'none'}")
    if H['domain']: o.append(f"Domain   : {H['domain']}")
    if H['hostinfo']: o.append(f"SMB info : {H['hostinfo']}")
    o.append(f"Phases   : {', '.join(H['phases']) or 'none finished'}")
    if H['hostnames']:
        o.append('Names    : ' + ', '.join(n + ('' if ine else ' (NOT in /etc/hosts!)') for n, src, ine in H['hostnames']))
    o.append(''); o.append('--- services ---')
    for (pr, p), d in H['ports'].items():
        s, v = svc_str(d)
        o.append(f"{str(p)+'/'+pr:<10} {s:<18} {v}")
        t = d['scripts'].get('http-title')
        if t: o.append(f"{'':<10} title: {t.splitlines()[0]}")
    if H['web']:
        o.append(''); o.append('--- web ---')
        for w in H['web']:
            flag = f"  [same page as {w['status'][8:]} — not fuzzed]" if w['status'].startswith('same-as:') else ''
            o.append(f"{w['url']}  [{w['code']}] {w['title']}{flag}")
            if w['location']: o.append(f"    redirects to {w['location']}")
            if w['screenshot']: o.append(f"    screenshot: {w['screenshot']}")
            for f in w['incomplete']: o.append(f"    !!! {f} INCOMPLETE (time limit) — see webfuzz/{f[:-4]}.TIMEOUT.txt")
            for c, u, r in sorted(w['hits'], key=lambda h: h[1])[:60]:
                o.append(f"    {c}  {u}" + (f"  -> {r}" if r else ''))
            if len(w['hits']) > 60: o.append(f"    ... {len(w['hits'])-60} more in webfuzz/")
    o.append(''); o.append('--- highlights (verify manually) ---')
    for t, txt in H['findings']: o.append(f"  [{t}] {txt}")
    for p, c, s in H['cves'][:20]: o.append(f"  [cve] {p} {c} {s}")
    if len(H['cves']) > 20: o.append(f"  ... {len(H['cves'])-20} more CVEs in nmap/CVEs_{ip}.nmap")
    if H['users']: o.append(f"  [users] {len(H['users'])} in recon/users.txt")
    missing = [n for n, src, ine in H['hostnames'] if not ine]
    if missing:
        o.append(''); o.append('--- hostnames seen but not in /etc/hosts ---')
        for n in missing: o.append(f"  echo '{ip} {n}' | sudo tee -a /etc/hosts && rafinha-scan {n}")
    return '\n'.join(o) + '\n'

def to_xml(H, parent):
    h = ET.SubElement(parent, 'host', ip=H['ip'], domain=H['domain'], smb_info=H['hostinfo'], directory=H['dir'])
    ET.SubElement(h, 'phases').text = ','.join(H['phases'])
    hn = ET.SubElement(h, 'hostnames')
    for n, src, ine in H['hostnames']:
        ET.SubElement(hn, 'hostname', source=src, in_etc_hosts='yes' if ine else 'no').text = n
    ps = ET.SubElement(h, 'ports')
    for (pr, p), d in H['ports'].items():
        e = ET.SubElement(ps, 'port', protocol=pr, portid=str(p), state='open', service=d['service'],
                          product=d['product'], version=d['version'], extrainfo=d['extrainfo'], tunnel=d['tunnel'])
        for sid, out in d['scripts'].items():
            ET.SubElement(e, 'script', id=sid).text = out
    we = ET.SubElement(h, 'web')
    for w in H['web']:
        t = ET.SubElement(we, 'target', url=w['url'], host=w['label'], port=w['port'], scheme=w['scheme'],
                          status=w['status'], http_code=w['code'], size=w['size'], redirect=w['location'],
                          screenshot=w['screenshot'], fuzz_complete='no' if w['incomplete'] else 'yes')
        ET.SubElement(t, 'title').text = w['title']
        for c, u, r in w['hits']:
            ET.SubElement(t, 'path', status=c, url=u, redirect=r)
    fe = ET.SubElement(h, 'findings')
    for typ, txt in H['findings']: ET.SubElement(fe, 'finding', type=typ).text = txt
    for p, c, s in H['cves']: ET.SubElement(fe, 'finding', type='cve', port=p, cvss=str(s)).text = c
    us = ET.SubElement(h, 'users', count=str(len(H['users'])))
    for u in H['users']: ET.SubElement(us, 'user').text = u
    ie = ET.SubElement(h, 'incomplete')
    for i in H['incomplete']:
        ET.SubElement(ie, 'scan', name=i['name'], limit=i['limit'], date=i['date']).text = i['command']
    return h

def write_xml(root, path):
    tree = ET.ElementTree(root)
    if hasattr(ET, 'indent'): ET.indent(tree)
    tree.write(path, encoding='utf-8', xml_declaration=True)

def mkroot():
    return ET.Element('rafinha-scan', version='2.0', generated=datetime.datetime.now().isoformat(timespec='seconds'))

combined_root, hostdirs = sys.argv[1], sys.argv[2:]
allr = mkroot(); txts = []
for hd in hostdirs:
    try: H = parse_host(hd)
    except Exception as e:
        print(f'summary failed for {hd}: {e}', file=sys.stderr); continue
    t = to_txt(H); txts.append(t)
    with open(os.path.join(hd, 'summary.txt'), 'w') as f: f.write(t)
    r = mkroot(); to_xml(H, r); write_xml(r, os.path.join(hd, 'summary.xml'))
    to_xml(H, allr)
if combined_root:
    with open(os.path.join(combined_root, 'summary.txt'), 'w') as f: f.write('\n\n'.join(txts))
    write_xml(allr, os.path.join(combined_root, 'summary.xml'))
PY
}

# ============================== route check ===================================
# route_ok <ip>: refuse targets whose traffic would just fall through the default
# route (e.g. eth0 → your LAN / the internet) instead of the VPN or a pivot.
# OK: a specific route (tun0, ligolo, directly connected subnet) or a default
# route that itself goes through a tunnel. Sets ROUTE_INFO when it refuses.
route_ok() {
  ROUTE_INFO=""
  have ip || return 0
  local r dev="" via="" d ddev="" dvia=""
  if ! r=$(ip -4 route get "$1" 2>/dev/null); then ROUTE_INFO="no route at all"; return 1; fi
  [[ $r == local* ]] && return 0
  [[ $r =~ \ dev\ ([^ ]+) ]] && dev=${BASH_REMATCH[1]}
  [[ $r =~ \ via\ ([^ ]+) ]] && via=${BASH_REMATCH[1]}
  [[ $dev == lo || -z $via ]] && return 0          # loopback / directly connected
  d=$(ip -4 route show default 2>/dev/null | head -1)
  [[ -z $d ]] && return 0
  [[ $d =~ \ dev\ ([^ ]+) ]] && ddev=${BASH_REMATCH[1]}
  [[ $d =~ \ via\ ([^ ]+) ]] && dvia=${BASH_REMATCH[1]}
  if [[ $dev == "$ddev" && $via == "$dvia" ]]; then
    case $dev in tun*|tap*|wg*|ppp*|ligolo*|utun*) return 0 ;; esac
    ROUTE_INFO="would use the default route: via $via dev $dev"
    return 1
  fi
  return 0
}

route_refuse() { # target
  warn "${R}skip $1${N} — not routed through the VPN/pivot (${ROUTE_INFO})."
  warn "    traffic would leave through your normal network; add a route or pass --force"
}

# ============================== main ==========================================
usage() {
  cat <<EOF
${W}rafinha-scan v$VERSION${N} — event-driven, resumable OSCP recon

Usage: rafinha-scan [options] <target> [target...]
  target   IP           10.10.10.5
           FQDN         box.htb   (must resolve, e.g. via /etc/hosts; results go to scans/<its IP>/
                                   — on a box already scanned this just adds the vhost)
           CIDR         10.10.10.0/24 (ping-sweeps it, then scans live hosts — handy after a pivot)

Options:
  -d DOMAIN      AD/DNS domain (otherwise auto-detected from LDAP/SMB/nmap)
  -f FILE        read targets from FILE (one per line)
  -o DIR         output root (default: ./scans)
  --fresh        ignore previous progress for these hosts and redo everything
  --summary      only rebuild summary.txt/xml from what is on disk (no scanning);
                 with no target, rebuilds every host in the output root
  --all-vhosts   fuzz every vhost, even ones that serve the same page as the IP
  --force        scan targets even when they are not routed through a VPN/pivot
  --no-full      skip the full -p- TCP scan
  --no-udp       skip UDP
  --no-vuln      skip searchsploit / vulners / vuln scripts
  -h             help

Re-running the same command resumes an interrupted scan.
Ctrl-C stops everything. Watch progress with: tail -f scans/<ip>/rafinha.log
EOF
}

DOMAIN=""; OUTROOT="$PWD/scans"; DO_FULL=1; DO_UDP=1; DO_VULN=1
FRESH=0; SUMMARY_ONLY=0; ALL_VHOSTS=0; FORCE=0; SKIPPED=()
TARGETS=()
while (( $# )); do
  case $1 in
    -d) DOMAIN=${2,,}; shift ;;
    -o) OUTROOT=$2; shift ;;
    -f) [[ -f $2 ]] || { echo "no such file: $2" >&2; exit 1; }
        mapfile -t -O "${#TARGETS[@]}" TARGETS < <(grep -vE '^\s*(#|$)' "$2" | sed 's/[[:space:]]//g'); shift ;;
    --fresh)      FRESH=1 ;;
    --summary)    SUMMARY_ONLY=1 ;;
    --all-vhosts) ALL_VHOSTS=1 ;;
    --force)      FORCE=1 ;;
    --no-full)    DO_FULL=0 ;;
    --no-udp)     DO_UDP=0 ;;
    --no-vuln)    DO_VULN=0 ;;
    -h|--help)    usage; exit 0 ;;
    -*) echo "unknown option $1" >&2; usage; exit 1 ;;
    *)  TARGETS+=("$1") ;;
  esac
  shift
done
mkdir -p "$OUTROOT"; OUTROOT=$(cd "$OUTROOT" && pwd)

all_hostdirs() { local d; for d in "$OUTROOT"/*/; do [[ -d $d/nmap ]] && echo "${d%/}"; done; }

resolve4() { getent ahostsv4 "$1" 2>/dev/null | awk 'NR==1{print $1}'; }

# ---- summary-only mode
if (( SUMMARY_ONLY )); then
  have python3 || { echo "python3 is required for summaries" >&2; exit 1; }
  dirs=()
  for t in "${TARGETS[@]}"; do
    [[ $t =~ ^[0-9]+(\.[0-9]+){3}$ ]] || t=$(resolve4 "$t")
    [[ -d $OUTROOT/$t ]] && dirs+=("$OUTROOT/$t")
  done
  (( ${#TARGETS[@]} )) || mapfile -t dirs < <(all_hostdirs)
  (( ${#dirs[@]} )) || { echo "nothing to summarise in $OUTROOT" >&2; exit 1; }
  py_summary "" "${dirs[@]}"
  mapfile -t every < <(all_hostdirs)
  py_summary "$OUTROOT" "${every[@]}"
  for d in "${dirs[@]}"; do cat "$d/summary.txt"; echo; done
  ok "summaries rebuilt → $OUTROOT/summary.{txt,xml}"
  exit 0
fi

(( ${#TARGETS[@]} )) || { usage; exit 1; }
have nmap || { echo "nmap is required" >&2; exit 1; }
have curl || { echo "curl is required" >&2; exit 1; }

# missing-tool report (non-fatal)
missing=()
for t in whatweb nikto feroxbuster sslscan wpscan joomscan droopescan nxc smbmap smbclient enum4linux-ng \
         rpcclient kerbrute ldapsearch dnsrecon dig host showmount odat smtp-user-enum onesixtyone \
         snmp-check snmpwalk searchsploit python3 flock; do have "$t" || missing+=("$t"); done
pick_bin impacket-GetNPUsers GetNPUsers.py >/dev/null || missing+=("impacket")
pick_bin chromium chromium-browser google-chrome google-chrome-stable cutycapt gowitness >/dev/null || missing+=("chromium(screenshots)")
(( ${#missing[@]} )) && warn "not installed (those steps will be skipped): ${missing[*]}"

# ---- resolve targets → IPs (+ vhost names per IP)
declare -A NAMES=()
HOSTS=()
for t in "${TARGETS[@]}"; do
  if [[ $t == */* ]]; then
    if (( ! FORCE )) && ! route_ok "${t%/*}"; then route_refuse "$t"; SKIPPED+=("$t"); continue; fi
    tag=${t//\//_}
    info "sweeping $t for live hosts"
    nmap -T4 --max-retries 1 --max-scan-delay 20 -n -sn -oN "$OUTROOT/Network_${tag}.nmap" "$t" </dev/null >/dev/null 2>&1
    mapfile -t live < <(awk '/^Nmap scan report for/{print $NF}' "$OUTROOT/Network_${tag}.nmap" | tr -d '()')
    ok "$t: ${#live[@]} live host(s): ${live[*]}"
    warn "hosts that block ping are missed by a sweep — add them explicitly"
    HOSTS+=("${live[@]}")
  elif [[ $t =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
    HOSTS+=("$t")
  else
    a=$(resolve4 "$t")
    if [[ -z $a ]]; then err "cannot resolve '$t' — add it to /etc/hosts first"; continue; fi
    info "$t → $a (scanned as a vhost of $a)"
    HOSTS+=("$a"); NAMES[$a]+=" ${t,,}"
  fi
done
mapfile -t HOSTS < <(printf '%s\n' "${HOSTS[@]}" | awk 'NF && !seen[$0]++')

# ---- route check: never let a scan leak out of the default route
if (( ! FORCE )); then
  routed=()
  for h in "${HOSTS[@]}"; do
    if route_ok "$h"; then routed+=("$h"); else route_refuse "$h"; SKIPPED+=("$h"); fi
  done
  HOSTS=("${routed[@]}")
fi
if (( ${#SKIPPED[@]} )); then
  printf '%s\n' "${SKIPPED[@]}" > "$OUTROOT/skipped_no_route.txt"
else
  rm -f "$OUTROOT/skipped_no_route.txt"
fi
(( ${#HOSTS[@]} )) || { err "no hosts to scan"; exit 1; }

# ---- root for UDP
SUDO=""
need_udp=0
for h in "${HOSTS[@]}"; do [[ -e $OUTROOT/$h/.state/phase_udp ]] || need_udp=1; done
if (( DO_UDP && need_udp )) && (( EUID != 0 )); then
  if have sudo && sudo -v; then SUDO="sudo"
  else warn "no sudo — UDP scan disabled"; DO_UDP=0; fi
fi

# every process below us — `timeout` moves tools into their own process group,
# so neither Ctrl-C nor `kill 0` would reach them
descendants() { local c; for c in $(pgrep -P "$1" 2>/dev/null); do descendants "$c"; echo "$c"; done; }
cleanup() {
  trap - INT TERM
  echo; warn "interrupted — killing all scans (re-run the same command to resume)"
  local pids; pids=$(descendants $$)
  # shellcheck disable=SC2086
  [[ -n $pids ]] && kill -TERM $pids 2>/dev/null
  sleep 2
  pids=$(descendants $$)
  # shellcheck disable=SC2086
  [[ -n $pids ]] && kill -KILL $pids 2>/dev/null
  exit 130
}
trap cleanup INT TERM

info "targets: ${HOSTS[*]}  →  $OUTROOT"
HOST_PIDS=()
for h in "${HOSTS[@]}"; do
  # shellcheck disable=SC2086
  ( scan_host "$h" ${NAMES[$h]} ) &
  HOST_PIDS+=($!)
done

KEEPALIVE=""
if [[ -n $SUDO ]]; then
  ( while kill -0 $$ 2>/dev/null; do sudo -n true 2>/dev/null; sleep 50; done ) &
  KEEPALIVE=$!
fi

wait "${HOST_PIDS[@]}"
[[ -n $KEEPALIVE ]] && kill "$KEEPALIVE" 2>/dev/null
ip=""
if have python3; then
  mapfile -t every < <(all_hostdirs)
  py_summary "$OUTROOT" "${every[@]}"
fi
ok "all hosts done → $OUTROOT/summary.{txt,xml}"
(( ${#SKIPPED[@]} )) && warn "not scanned (no route through VPN/pivot): ${SKIPPED[*]}  → $OUTROOT/skipped_no_route.txt"
exit 0
