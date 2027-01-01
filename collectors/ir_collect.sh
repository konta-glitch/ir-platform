#!/bin/sh
#
# IR Collector - standalone forensic artifact collector for Linux and macOS.
# Needs only what every system has: sh, awk, sed, find, tar. No Python.
# It reads; the only thing it writes is its own output.
#
#   sudo sh ir_collect.sh                   full collection (recommended)
#   sudo sh ir_collect.sh --quick           live state and persistence only
#   sudo sh ir_collect.sh --collect-files   also copy suspicious files, for YARA
#   sudo sh ir_collect.sh --loki DIR        also scan files and process memory with
#                                           Loki-RS from DIR (scripts/get-loki.sh)
#   sudo sh ir_collect.sh --audit-trail     also list every file on the disk
#   sudo sh ir_collect.sh --output DIR      where to put the archive (default: here)
#   sh ir_collect.sh --print-config         only show what would be collected
#
# The archive holds personal data (command history, logins, file names).
# Get authorisation first and handle it as evidence.
#
# What could not be collected is written to collection_log.json, and the
# platform shows it in the report. An empty result is not a clean result.

export LC_ALL=C TZ=UTC0 COPYFILE_DISABLE=1
umask 077
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"

usage() { sed -n '3,21s/^# \{0,1\}//p' "$0"; }

QUICK=false FILES=false AUDIT=false SHOW=false LOKI= DEST=$(pwd) MAX_MB=32
while [ $# -gt 0 ]; do
    case $1 in
        -q|--quick) QUICK=true ;;
        --collect-files) FILES=true ;;
        --audit-trail) AUDIT=true ;;
        --print-config) SHOW=true ;;
        --loki) [ $# -gt 1 ] || { echo "--loki needs the folder of Loki-RS" >&2; exit 2; }; shift; LOKI=$1 ;;
        -o|--output) [ $# -gt 1 ] || { echo "--output needs a folder" >&2; exit 2; }; shift; DEST=$1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done
[ -d "$DEST" ] && [ -w "$DEST" ] || { echo "Cannot write to $DEST" >&2; exit 2; }
DEST=$(cd "$DEST" && pwd)
if [ -n "$LOKI" ]; then
    [ -x "$LOKI/loki" ] && [ -d "$LOKI/signatures" ] || { echo "No loki program and signatures folder in $LOKI" >&2; exit 2; }
    LOKI=$(cd "$LOKI" && pwd)
fi

OS=$(uname -s)
case $OS in
    Linux) MAC=false ;;
    Darwin) MAC=true ;;
    *) echo "Unsupported system: $OS" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] && ROOT=true || ROOT=false
# uname -n on a Mac is often just the address the router gave it.
$MAC && HOST=$(scutil --get LocalHostName 2>/dev/null) || HOST=
HOST=${HOST:-$(uname -n)}
NAME="IR_$(printf %s "$HOST" | tr -c 'A-Za-z0-9.-' '_')_$(date +%Y%m%d_%H%M%S)"

WORK=$(mktemp -d "$DEST/.ir_collect.XXXXXX") || exit 1
OUT="$WORK/$NAME"
TMP="$WORK/tmp"
mkdir "$OUT" "$TMP" || exit 1
trap 'rm -rf "$WORK"' EXIT
job=
trap '[ -z "$job" ] || kill $job 2>/dev/null; echo; echo "Interrupted, nothing was kept." >&2; exit 130' INT TERM HUP
: > "$TMP/log"

TAB=$(printf '\t')
have() { command -v "$1" >/dev/null 2>&1; }

# ---- Output -----------------------------------------------------------------

# Lines of tab-separated fields to a JSON list of objects: rows "name path" < tsv
rows() {
    tr -d '\000-\010\013-\037\177' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' |
    awk -F "$TAB" -v names="$1" '
        BEGIN { n = split(names, k, " "); ORS = ""; print "[" }
        NF {
            print (seen++ ? ",\n{" : "{")
            for (i = 1; i <= n; i++) {
                print (i > 1 ? "," : "") "\"" k[i] "\":\"" $i
                if (i == n) for (j = n + 1; j <= NF; j++) print " " $j
                print "\""
            }
            print "}"
        }
        END { print "]\n" }'
}

# note ARTIFACT STATUS REASON      status: error (nothing) or partial
note() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$TMP/log"; }

# collect ARTIFACT "field names" FUNCTION      the function prints the rows
collect() {
    $SHOW && { printf '  %-24s %s\n' "$1" "$2"; return; }
    printf '  [*] %-24s' "$1"
    : > "$TMP/why"
    "$3" > "$TMP/tsv" 2> "$TMP/err"
    count=$(grep -c . "$TMP/tsv")
    if [ "$count" = 0 ] && [ -s "$TMP/why" ]; then
        note "$1" error "$(head -n 1 "$TMP/why")"
        echo " not collected: $(head -n 1 "$TMP/why")"
        return
    fi
    while read -r why; do note "$1" partial "$why"; done < "$TMP/why"
    rows "$2" < "$TMP/tsv" > "$OUT/$1.json"
    echo " $count"
}
# Called by a collecting function: why something is missing.
missing() { echo "$*" >> "$TMP/why"; }

# limited SECONDS COMMAND...      macOS has no timeout(1)
limited() {
    secs=$1; shift
    "$@" & job=$!
    ( n=0; while [ $n -lt "$secs" ]; do sleep 1; kill -0 $job 2>/dev/null || exit 0; n=$((n + 1)); done
      kill $job 2>/dev/null ) >/dev/null 2>&1 & guard=$!
    wait $job 2>/dev/null; code=$?
    kill $guard 2>/dev/null; wait $guard 2>/dev/null
    job=
    [ $code -lt 128 ] || missing "stopped after $secs seconds"
    return $code
}

# last_lines NUMBER      keeps the newest lines and says so when it cuts
last_lines() {
    cat > "$TMP/all"
    total=$(wc -l < "$TMP/all" | tr -d ' ')
    [ "$total" -le "$1" ] || missing "only the newest $1 of $total lines"
    tail -n "$1" "$TMP/all"
}

AWK_TIME='function iso(e,  d, s, z, era, doe, yoe, doy, mp, day, m, y) {
    if (e == "" || e + 0 <= 0) return ""
    e = int(e); d = int(e / 86400); s = e - d * 86400
    z = d + 719468; era = int(z / 146097); doe = z - era * 146097
    yoe = int((doe - int(doe / 1460) + int(doe / 36524) - int(doe / 146096)) / 365)
    doy = doe - (365 * yoe + int(yoe / 4) - int(yoe / 100)); mp = int((5 * doy + 2) / 153)
    day = doy - int((153 * mp + 2) / 5) + 1; m = mp < 10 ? mp + 3 : mp - 9
    y = yoe + era * 400 + (m <= 2)
    return sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, day, int(s / 3600), int(s % 3600 / 60), s % 60) }'

# File names on input, one per line -> path size mode owner modified changed
describe() {
    if $MAC; then
        tr '\n' '\0' | xargs -0 stat -f "%z$TAB%Sp$TAB%Su$TAB%m$TAB%c$TAB%N" 2>/dev/null
    else
        tr '\n' '\0' | xargs -0 stat -c "%s$TAB%A$TAB%U$TAB%Y$TAB%Z$TAB%n" 2>/dev/null
    fi | awk -F "$TAB" -v OFS="$TAB" "$AWK_TIME"' NF >= 6 { print $6, $1, $2, $3, iso($4), iso($5) }'
}
modified() { printf '%s\n' "$1" | describe | cut -f5; }

# File names on input -> path sha256
hashes() {
    if have sha256sum; then set -- sha256sum
    elif have shasum; then set -- shasum -a 256
    else missing "no sha256 tool, files have no hash"; cat >/dev/null; return; fi
    tr '\n' '\0' | xargs -0 "$@" 2>/dev/null | awk -v OFS="$TAB" '
        /^[0-9a-f]/ { h = $1; sub(/^[0-9a-f]+ [ *]/, ""); print $0, h }'
}

# join_on FILE COLUMN      adds the value of FILE (key <tab> value) as last field
join_on() {
    # Names go through the environment: awk -v would read a backslash in them.
    JOIN_TABLE=$1 awk -F "$TAB" -v OFS="$TAB" -v col="$2" '
        BEGIN { table = ENVIRON["JOIN_TABLE"]; while ((getline line < table) > 0) { i = index(line, FS); v[substr(line, 1, i - 1)] = substr(line, i + 1) } }
        { print $0, v[$col] }'
}

# FILE -> its lines that are not empty or comments, on one line each
code_lines() { grep -v '^[[:space:]]*\(#\|$\)' "$1" 2>/dev/null | tr '\t' ' '; }

# user <tab> home folder of everyone who has one
if $MAC; then
    for h in /Users/* /var/root; do
        [ -d "$h" ] && [ "$h" != /Users/Shared ] && printf '%s\t%s\n' "$(basename "$h")" "$h"
    done > "$TMP/homes"
else
    awk -F: -v OFS="$TAB" '$6 ~ "^/." && !seen[$6]++ && $6 !~ "^/(bin|sbin|dev|proc|usr/s?bin|nonexistent)$" { print $1, $6 }' \
        /etc/passwd | while IFS="$TAB" read -r u h; do [ -d "$h" ] && printf '%s\t%s\n' "$u" "$h"; done > "$TMP/homes"
fi

echo
echo "  IR Collector - $HOST ($OS $(uname -r))"
echo "  Mode: $($QUICK && echo quick || echo full)$($FILES && echo ', with file content')$([ -n "$LOKI" ] && echo ', with Loki-RS')"
$SHOW && echo "  Nothing is collected now. Lists, and the fields of each:"
if ! $ROOT && ! $SHOW; then
    echo "  [!] Not running as root: other users' processes, logs and files will be missing"
    note "whole collection" partial "not run as root: other users' processes, protected logs and files are missing"
fi
echo

# ---- System -----------------------------------------------------------------

system_info() {
    if $MAC; then
        version="$(sw_vers -productName) $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
        boot=$(sysctl -n kern.boottime | sed 's/^{ sec = \([0-9]*\).*/\1/')
        zone=$(readlink /etc/localtime | sed 's/.*zoneinfo\///')
    else
        version=$(sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\).*/\1/p' /etc/os-release)
        boot=$(awk '$1 == "btime" { print $2 }' /proc/stat)
        zone=$(cat /etc/timezone 2>/dev/null || readlink /etc/localtime | sed 's/.*zoneinfo\///')
    fi
    printf '%s\t' "$HOST" "$OS" "$version" "$(uname -r)" "$(uname -m)"
    echo "$boot" | awk "$AWK_TIME"'{ printf "%s\t", iso($1) }'
    printf '%s\t' "$zone" "$(date +%Y-%m-%dT%H:%M:%SZ)" "$(id -un)"
    printf '%s\n' "$ROOT"
}
collect system_info "hostname os os_version kernel architecture last_boot timezone collection_time user is_root" system_info

# ---- Processes ----------------------------------------------------------------

processes_linux() {
    hertz=$(getconf CLK_TCK 2>/dev/null || echo 100)
    boot=$(awk '$1 == "btime" { print $2 }' /proc/stat)
    awk -F: -v OFS="$TAB" '{ print $3, $1 }' /etc/passwd > "$TMP/uids"
    : > "$TMP/deleted"
    for p in /proc/[0-9]*; do
        pid=${p#/proc/}
        stat=$(cat "$p/stat" 2>/dev/null) || continue
        name=${stat#*(}; name=${name%)*}
        set -f; set -- ${stat##*) }; set +f
        ppid=$2; start=${20}
        exe=$(readlink "$p/exe" 2>/dev/null)
        # A deleted or in-memory program can still be hashed through /proc.
        case $exe in *" (deleted)"|/memfd:*) echo "$p/exe" | hashes | sed "s|^[^$TAB]*|$pid|" >> "$TMP/deleted" ;; esac
        preload=$(tr '\000' '\n' < "$p/environ" 2>/dev/null | sed -n 's/^LD_PRELOAD=//p' | head -n 1)
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$ppid" \
            "$(awk '$1 == "Uid:" { print $2 }' "$p/status" 2>/dev/null)" "$name" "$exe" \
            "$((boot + ${start:-0} / hertz))" "$preload" \
            "$(tr '\000\t\n' '   ' < "$p/cmdline" 2>/dev/null)"
    done > "$TMP/ps"
    cut -f5 "$TMP/ps" | grep '^/' | grep -v '(deleted)$' | sort -u | tee "$TMP/programs" | hashes > "$TMP/sha"
    join_on "$TMP/uids" 3 < "$TMP/ps" | join_on "$TMP/sha" 5 | join_on "$TMP/deleted" 1 |
        awk -F "$TAB" -v OFS="$TAB" "$AWK_TIME"'{ print $1, $2, ($9 == "" ? $3 : $9), $4, $5, iso($6), $7, $10 $11, $8 }'
}
processes_mac() {
    # Two calls: both the program and its arguments may contain spaces.
    ps -axwwo pid=,args= | sed "s/^ *\([0-9]*\) /\1$TAB/" > "$TMP/args"
    ps -axwwo pid=,ppid=,user=,lstart=,comm= | awk -v OFS="$TAB" '{
        pid = $1; ppid = $2; user = $3
        when = sprintf("%s-%02d-%02dT%sZ", $8, (index("JanFebMarAprMayJunJulAugSepOctNovDec", $5) + 2) / 3, $6, $7)
        for (i = 0; i < 8; i++) sub(/^ *[^ ]+/, "")
        sub(/^ */, ""); n = split($0, part, "/"); print pid, ppid, user, part[n], $0, when, "" }' > "$TMP/ps"
    cut -f5 "$TMP/ps" | grep '^/' | sort -u | tee "$TMP/programs" | hashes > "$TMP/sha"
    join_on "$TMP/sha" 5 < "$TMP/ps" | join_on "$TMP/args" 1
}
$MAC && f=processes_mac || f=processes_linux
collect processes "pid ppid user name path create_time ld_preload sha256 cmdline" $f

# ---- Network ------------------------------------------------------------------

# -> proto state local remote pid process_name user
sockets() {
    if have lsof && $MAC; then
        lsof -nP -iTCP -iUDP 2>/dev/null | awk -v OFS="$TAB" 'NR > 1 {
            state = $NF ~ /^\(/ ? substr($NF, 2, length($NF) - 2) : ""; name = state == "" ? $NF : $(NF - 1)
            i = index(name, "->"); gsub(/\\x20/, " ", $1)
            print tolower($8), state, i ? substr(name, 1, i - 1) : name, i ? substr(name, i + 2) : "", $2, $1, $3 }'
    elif have ss; then
        ss -tunap 2>/dev/null | awk -v OFS="$TAB" 'NR > 1 {
            pid = name = ""
            if (match($0, /pid=[0-9]+/)) pid = substr($0, RSTART + 4, RLENGTH - 4)
            if (match($0, /\(\("[^"]*"/)) name = substr($0, RSTART + 3, RLENGTH - 4)
            state = $2 == "ESTAB" ? "ESTABLISHED" : $2; print $1, state, $5, $6, pid, name, "" }'
    elif have netstat; then
        netstat -tunap 2>/dev/null | awk -v OFS="$TAB" '/^(tcp|udp)/ {
            state = /^tcp/ ? $6 : ""; who = /^tcp/ ? $7 : $NF; i = index(who, "/")
            print $1, state, $4, $5, i ? substr(who, 1, i - 1) : "", i ? substr(who, i + 1) : "", "" }'
    elif [ -r /proc/net/tcp ]; then
        missing "no ss or netstat: IPv4 TCP only, without process names"
        awk -v OFS="$TAB" 'function hex(s,  i, n) { n = 0; for (i = 1; i <= length(s); i++) n = n * 16 + index("0123456789ABCDEF", substr(s, i, 1)) - 1; return n }
            function addr(s) { return hex(substr(s, 7, 2)) "." hex(substr(s, 5, 2)) "." hex(substr(s, 3, 2)) "." hex(substr(s, 1, 2)) ":" hex(substr(s, 10)) }
            NR > 1 { print "tcp", $4 == "0A" ? "LISTEN" : $4 == "01" ? "ESTABLISHED" : "STATE_" $4, addr($2), addr($3), "", "", "" }' /proc/net/tcp
    else
        missing "no lsof, ss or netstat"
    fi
}
connections() { sockets > "$TMP/sockets"; awk -F "$TAB" '$2 != "LISTEN" && $4 != "" && $4 !~ /[:.]\*$/' "$TMP/sockets"; }
listening() { awk -F "$TAB" '!($2 != "LISTEN" && $4 != "" && $4 !~ /[:.]\*$/)' "$TMP/sockets"; }
arp_table() {
    if $MAC; then arp -an | awk -v OFS="$TAB" '{ gsub(/[()]/, "", $2); print $2, $4, $6 }'
    else awk -v OFS="$TAB" 'NR > 1 { print $1, $4, $6 }' /proc/net/arp; fi
}
interfaces() {
    if have ip; then ip -o addr | awk -v OFS="$TAB" '{ print $2, $3, $4 }'
    elif have ifconfig; then ifconfig | awk -v OFS="$TAB" '/^[a-z]/ { i = $1; sub(/:$/, "", i) } $1 ~ /^inet6?$/ { print i, $1, $2 }'
    else missing "no ip or ifconfig"; fi
}
name_settings() {
    for f in /etc/hosts /etc/resolv.conf; do
        [ -r "$f" ] && grep -v '^[[:space:]]*\(#\|$\)' "$f" | tr '\t' ' ' | sed "s|^|$f$TAB|"
    done
}
sockets_fields="proto state local remote pid process_name user"
collect network_connections "$sockets_fields" connections
collect listening_ports "$sockets_fields" listening
collect arp_table "ip mac interface" arp_table
collect network_interfaces "interface family address" interfaces
collect hosts_and_resolver "path line" name_settings

shares() {
    if $MAC; then
        sharing -l 2>/dev/null | awk -v OFS="$TAB" '
            function out() { if (path != "") print name, path, "smb/afp", opts; name = path = opts = "" }
            { v = $0; sub(/^[^:]*:[ \t]*/, "", v); gsub(/\t/, " ", v) }
            /^name:/ { out(); name = v } /^path:/ { path = v } /guest access:/ { opts = opts "guest access " v " " }
            END { out() }'
        return
    fi
    [ -r /etc/exports ] && code_lines /etc/exports | awk -v OFS="$TAB" '{ p = $1; $1 = ""; print p, p, "nfs", $0 }'
    [ -r /etc/samba/smb.conf ] && awk -v OFS="$TAB" '
        function out() { if (name != "" && name != "global") print name, path, "smb", opts; path = opts = "" }
        /^[ \t]*[#;]/ { next }
        /^[ \t]*\[/ { out(); name = $0; gsub(/^[ \t]*\[|\].*$/, "", name); next }
        { i = index($0, "="); k = substr($0, 1, i - 1); v = substr($0, i + 1); gsub(/^[ \t]+|[ \t]+$/, "", k); gsub(/^[ \t]+|[ \t]+$/, "", v) }
        k == "path" { path = v } k ~ /^(guest ok|public|writable|writeable|read only|valid users)$/ { opts = opts k "=" v "; " }
        END { out() }' /etc/samba/smb.conf
    true
}
firewall_rules() {
    if $MAC; then
        /usr/libexec/ApplicationFirewall/socketfilterfw --listapps 2>/dev/null | awk -v OFS="$TAB" '
            /^[0-9]+ :/ { sub(/^[0-9]+ : */, ""); app = $0; next } app != "" && NF { gsub(/^[ \t(]+|[ \t)]+$/, ""); print "application", app ": " $0; app = "" }'
        $ROOT && pfctl -sr 2>/dev/null | sed "s/^/pf$TAB/"
        return
    fi
    $ROOT || { missing "needs root"; return; }
    found=false
    if have nft; then
        if nft list ruleset > "$TMP/nft" 2> "$TMP/nft_err"; then found=true; tr '\t' ' ' < "$TMP/nft" | sed "s/^/nft$TAB/"
        else missing "nft: $(head -n 1 "$TMP/nft_err")"; fi
    fi
    for t in iptables ip6tables; do
        # With nft underneath these are the same rules.
        have $t-save && ! $found && $t-save 2>/dev/null | grep -v '^#' | sed "s/^/$t$TAB/"
    done
    have nft || have iptables-save || missing "no nft or iptables"
}
collect shared_folders "name path type options" shares
collect firewall_rules "source rule" firewall_rules

# ---- Persistence ----------------------------------------------------------------

cron_jobs() {
    for f in /etc/crontab /etc/anacrontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* \
             /etc/cron.monthly/* /var/spool/cron/* /var/spool/cron/crontabs/* /usr/lib/cron/tabs/* \
             /etc/periodic/*/* /var/at/jobs/* /var/spool/at/* /var/spool/cron/atjobs/*; do
        [ -f "$f" ] || continue
        [ -r "$f" ] || { missing "$f is not readable"; continue; }
        when=$(modified "$f")
        case $f in
            /etc/cron.[hdwm]*ly/*|/etc/periodic/*) schedule=$(basename "$(dirname "$f")") ;;
            *) schedule= ;;
        esac
        code_lines "$f" | sed "s|^|$f$TAB$when$TAB$schedule$TAB|"
    done
    $ROOT || for d in /var/spool/cron/crontabs /usr/lib/cron/tabs; do
        [ -d "$d" ] && missing "crontabs of all users need root"
    done
    $ROOT || crontab -l 2>/dev/null | grep -v '^#' | sed "s|^|crontab of $(id -un)$TAB$TAB$TAB|"
}
collect cron_jobs "path modified schedule command" cron_jobs

systemd_units() {
    have systemctl && systemctl list-units --all --no-legend --no-pager --plain 2>/dev/null |
        awk -v OFS="$TAB" '{ print $1, $3 "/" $4 }' > "$TMP/active"
    [ -f "$TMP/active" ] || : > "$TMP/active"
    { for d in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system \
               /lib/systemd/system /etc/systemd/user; do
          [ -d "$d" ] && [ ! -L "${d%/systemd/*}" ] && find "$d" -type f \( -name '*.service' -o -name '*.timer' -o -name '*.path' -o -name '*.socket' -o -name '*.conf' \)
      done
      while IFS="$TAB" read -r u h; do find "$h/.config/systemd" -type f 2>/dev/null; done < "$TMP/homes"
    } | sort -u > "$TMP/units"
    [ -s "$TMP/units" ] || { missing "no systemd units on this system"; return; }
    describe < "$TMP/units" | awk -F "$TAB" -v OFS="$TAB" '{ print $1, $5 }' > "$TMP/unit_times"
    # One row per command a unit can start.
    tr '\n' '\0' < "$TMP/units" | xargs -0 awk -v OFS="$TAB" '
        FNR == 1 { user = "" }
        /^User=/ { user = substr($0, 6) }
        /^(Exec[A-Za-z]*|OnCalendar|OnBootSec|OnUnitActiveSec|PathExists|PathChanged|PathModified|Environment|EnvironmentFile|ListenStream)=./ {
            i = index($0, "="); n = split(FILENAME, p, "/"); v = substr($0, i + 1); gsub(/\t/, " ", v)
            if (substr($0, 1, 11) == "Environment" && v !~ /LD_PRELOAD|LD_LIBRARY_PATH/) next
            print p[n], FILENAME, user, substr($0, 1, i - 1), v }' |
        join_on "$TMP/unit_times" 2 | join_on "$TMP/active" 1 |
        awk -F "$TAB" -v OFS="$TAB" '{ print $1, $2, $3, $6, $7, $4, $5 }'
}

# FILE KEY      a plist value on one line
plist() { [ -f "$1" ] && /usr/libexec/PlistBuddy -c "Print :$2" "$1" 2>/dev/null | grep -v '^\(Array {\|Dict {\|}\)$' | sed 's/^ *//' | tr '\n\t' '  ' | sed 's/ $//'; }

signer() {      # who signed a program: "Apple", "unsigned", or the certificate name
    [ -e "$1" ] || { echo "file missing"; return; }
    info=$(codesign -dvv "$1" 2>&1)
    case $info in
        *"not signed"*) echo unsigned ;;
        *"Signature=adhoc"*) echo "ad hoc (no identity)" ;;
        *) printf '%s\n' "$info" | sed -n 's/^Authority=//p' | head -n 1 ;;
    esac
}
launch_items() {
    { find /Library/LaunchAgents /Library/LaunchDaemons /private/var/db/com.apple.xpc.launchd -name '*.plist' 2>/dev/null
      while IFS="$TAB" read -r u h; do
          ls "$h/Library" >/dev/null 2>&1 || { missing "$h/Library is not readable"; continue; }
          find "$h/Library/LaunchAgents" -name '*.plist' 2>/dev/null
      done < "$TMP/homes"
    } > "$TMP/plists"
    while read -r f; do
        /usr/libexec/PlistBuddy -c "Print :Label" "$f" >/dev/null 2>&1 || continue
        program=$(plist "$f" Program)
        first=$(plist "$f" ProgramArguments:0)
        command=$(plist "$f" ProgramArguments)
        target=${program:-$first}
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$(plist "$f" Label)" "$f" "$(modified "$f")" \
            "$(plist "$f" UserName)" "$(plist "$f" RunAtLoad)" "$(signer "$target")" "$target" "${command:-$program}"
    done < "$TMP/plists"
}
background_items() {
    $ROOT || { missing "needs root"; return; }
    limited 60 sfltool dumpbtm > "$TMP/btm" 2>/dev/null
    [ -s "$TMP/btm" ] || { missing "sfltool dumpbtm gave nothing (macOS 13 or later only)"; return; }
    awk -v OFS="$TAB" '
        function out() { if (name != "" || url != "") print name, dev, type, state, url, exe; name = dev = type = state = url = exe = "" }
        /^ *#[0-9]+:/ { out() }
        { v = $0; sub(/^[^:]*: */, "", v) }
        /^ *Name:/ { name = v } /^ *Developer Name:/ { dev = v } /^ *Type:/ { type = v }
        /^ *Disposition:/ { state = v } /^ *URL:/ { url = v } /^ *Executable Path:/ { exe = v }
        END { out() }' "$TMP/btm"
}
extensions() {
    kmutil showloaded --list-only 2>/dev/null | awk -v OFS="$TAB" '!/com\.apple\./ && /[0-9]/ { print "kernel", $6 " " $7, "", "" }'
    systemextensionsctl list 2>/dev/null | awk -F "$TAB" -v OFS="$TAB" '/\[/ && !/bundleID/ { print "system", $4, $3, $NF }'
}
profiles_list() {
    $ROOT || { missing "needs root"; return; }
    profiles list -all 2>/dev/null | grep -i 'profileIdentifier'
}
if $MAC; then
    collect launch_items "name path modified user run_at_load signed_by program command" launch_items
    collect background_items "name developer type state url path" background_items
    collect system_extensions "kind name team state" extensions
    collect configuration_profiles "line" profiles_list
else
    collect systemd_units "name path user modified state setting command" systemd_units
    kernel_modules() {
        awk -v OFS="$TAB" '{ print $1, $2, $4, $7 }' /proc/modules
    }
    collect kernel_modules "name size used_by taint" kernel_modules
fi

# Files that run at every login or start, line by line.
shell_startup() {
    { for f in /etc/profile /etc/profile.d/* /etc/bashrc /etc/bash.bashrc /etc/bash/bashrc /etc/zshrc /etc/zprofile \
               /etc/zshenv /etc/zsh/* /etc/environment /etc/rc.local /etc/rc.d/rc.local /etc/ld.so.preload \
               /etc/udev/rules.d/* /etc/update-motd.d/* /etc/launchd.conf; do
          [ -f "$f" ] && echo "$f"
      done
      while IFS="$TAB" read -r u h; do
          for f in .profile .bashrc .bash_profile .bash_login .bash_logout .zshrc .zprofile .zshenv .zlogin .zlogout \
                   .config/fish/config.fish .config/autostart/*.desktop .xprofile .ssh/rc; do
              eval 'for g in "$h"/'"$f"'; do [ -f "$g" ] && echo "$g"; done'
          done
      done < "$TMP/homes"
    } | sort -u | while read -r f; do
        when=$(modified "$f")
        code_lines "$f" | F=$f W=$when awk -v OFS="$TAB" '{ print ENVIRON["F"], ENVIRON["W"], $0 }'
    done
}
collect shell_profiles "path modified command" shell_startup

# ---- Users and access -------------------------------------------------------------

accounts() {
    if $MAC; then
        admins=" $(dscl . -read /Groups/admin GroupMembership 2>/dev/null | cut -d: -f2-) "
        dscl . -list /Users UniqueID | while read -r u id; do
            case $u in _*) continue ;; esac
            case $admins in *" $u "*) a=yes ;; *) a=no ;; esac
            printf '%s\t%s\t\t%s\t%s\t%s\t\n' "$u" "$id" \
                "$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | sed 's/^[^:]*: *//')" \
                "$(dscl . -read "/Users/$u" UserShell 2>/dev/null | sed 's/^[^:]*: *//')" "$a"
        done
    else
        admins=",$(awk -F: '$1 ~ /^(sudo|wheel|admin|docker)$/ { printf "%s,", $4 }' /etc/group)"
        # From the shadow file only whether a password is set, never the hash.
        : > "$TMP/shadow"
        if [ -r /etc/shadow ]; then
            awk -F: -v OFS="$TAB" '{ print $1, ($2 == "" ? "EMPTY" : $2 ~ /^[!*]/ ? "locked" : "set") }' /etc/shadow > "$TMP/shadow"
        else missing "password state needs root"; fi
        awk -F: -v OFS="$TAB" -v admins="$admins" '{ print $1, $3, $4, $6, $7, index(admins, "," $1 ",") ? "yes" : "no" }' /etc/passwd |
            join_on "$TMP/shadow" 1
    fi
}
collect users "name uid gid home shell admin password" accounts

sudo_rules() {
    $ROOT || { missing "needs root"; return; }
    for f in /etc/sudoers /etc/sudoers.d/*; do
        [ -f "$f" ] && code_lines "$f" | grep -v '^Defaults' | sed "s|^|$f$TAB|"
    done
}
collect sudo_rules "path line" sudo_rules

ssh_keys() {
    while IFS="$TAB" read -r u h; do
        [ -d "$h/.ssh" ] || continue
        for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
            [ -f "$f" ] || continue
            [ -r "$f" ] || { missing "$f is not readable"; continue; }
            w=$(modified "$f"); code_lines "$f" | U=$u F=$f W=$w awk -v OFS="$TAB" '{ print ENVIRON["U"], ENVIRON["F"], ENVIRON["W"], $0 }'
        done
    done < "$TMP/homes"
}
collect ssh_authorized_keys "user path modified key" ssh_keys

sshd_settings() {
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*; do
        [ -f "$f" ] && code_lines "$f" | sed "s|^|$f$TAB|"
    done
}
collect sshd_config "path line" sshd_settings

logins() { have last || { missing "no last command"; return; }; last | grep -v '^\([bw]tmp\|$\)' | last_lines 5000; }
failed_logins() {
    have lastb || { missing "no lastb command"; return; }
    $ROOT || { missing "needs root"; return; }
    lastb 2>/dev/null | grep -v '^\(btmp\|$\)' | last_lines 20000
}
who_is_on() { who; }
collect last_logins "line" logins
$MAC || collect failed_logins "line" failed_logins      # on macOS they are in auth_log
collect logged_in_users "line" who_is_on

# ---- Command history ---------------------------------------------------------------

shell_history() {
    while IFS="$TAB" read -r u h; do
        for f in "$h"/.bash_history "$h"/.zsh_history "$h"/.sh_history "$h"/.ash_history "$h"/.zsh_sessions/*.history \
                 "$h"/.python_history "$h"/.mysql_history "$h"/.psql_history "$h"/.local/share/fish/fish_history; do
            [ -f "$f" ] || continue
            [ -L "$f" ] && missing "$f is a link to $(readlink "$f")"
            [ -r "$f" ] || { missing "$f is not readable"; continue; }
            U=$u F=$f awk -v OFS="$TAB" "$AWK_TIME"'
                BEGIN { u = ENVIRON["U"]; f = ENVIRON["F"] }
                { gsub(/\t/, " ") }
                /^#[0-9]+$/ { t = substr($0, 2); next }
                /^: [0-9]+:[0-9]+;/ { split($2, p, ":"); t = p[1]; sub(/^[^;]*;/, "") }
                NF { print u, f, FNR, iso(t), $0; t = "" }' "$f"
        done
    done < "$TMP/homes" | last_lines 50000
}
collect shell_history "user path line_number timestamp command" shell_history

# ---- Slower parts ------------------------------------------------------------------

HUNT="/tmp /var/tmp /dev/shm /run/shm /home /root /opt /srv /var/www /etc /usr/local /boot"
$MAC && HUNT="/private/tmp /private/var/tmp /Users/Shared /Library/Application\ Support /usr/local /opt /private/etc"

# find in the folders above, on this disk only, without our own output
hunt() {
    eval "set -- $HUNT \"--\" \"\$@\""
    dirs=; while [ "$1" != -- ]; do [ -d "$1" ] && printf '%s\n' "$1"; shift; done > "$TMP/dirs"; shift
    $MAC && while IFS="$TAB" read -r u h; do
        for d in "$h" "$h/Downloads" "$h/Desktop" "$h/Library/Application Support" "$h/Library/LaunchAgents"; do
            [ -d "$d" ] && printf '%s\n' "$d"
        done
    done < "$TMP/homes" > "$TMP/mac_dirs"
    while read -r d; do limited 120 find "$d" -xdev -path "$WORK" -prune -o "$@" -print 2>/dev/null; done < "$TMP/dirs"
    # A whole home folder is too big on a Mac: only its top level is walked.
    $MAC && while read -r d; do
        case $d in */Users/*/*) depth=4 ;; *) depth=1 ;; esac
        find "$d" -xdev -maxdepth $depth -path "$WORK" -prune -o "$@" -print 2>/dev/null
    done < "$TMP/mac_dirs"
}

if ! $QUICK; then
    # Files that programs hold open, without the system's own libraries and programs.
    open_files() {
        if $MAC; then
            lsof -nP -d '^txt,^cwd,^rtd,^mem' -F pcun0tf 2>/dev/null | tr '\000' "$TAB" | awk -F "$TAB" -v OFS="$TAB" '
                /^p/ { pid = substr($1, 2); for (i = 2; i <= NF; i++) if ($i ~ /^c/) name = substr($i, 2) }
                /^f/ { type = file = ""; for (i = 1; i <= NF; i++) { if ($i ~ /^t/) type = substr($i, 2); if ($i ~ /^n/) file = substr($i, 2) }
                       if (type == "REG") print pid, name, file }'
        else
            find / -maxdepth 0 -printf '' 2>/dev/null && printf=true || printf=false
            for p in /proc/[0-9]*; do
                [ "$p" = /proc/$$ ] && continue
                if $printf; then find "$p/fd" -type l -printf '%l\n'; else for l in "$p"/fd/*; do readlink "$l"; done; fi 2>/dev/null | sed -n "s|^/|${p#/proc/}$TAB$(tr '\t|&' '   ' < "$p/comm" 2>/dev/null)$TAB/|p"
            done
        fi | grep -v "$TAB/\(dev\|proc\|sys\|usr\|System\)/" | grep -vF "$WORK" | awk '!seen[$0]++' | head -n 50000
    }
    collect open_files "pid process_name path" open_files

    recent_files() {
        hunt -type f -mtime -14 | sort -u > "$TMP/recent"
        describe < "$TMP/recent" | sort -t "$TAB" -k5,5r > "$TMP/recent_info"
        total=$(wc -l < "$TMP/recent_info" | tr -d ' ')
        [ "$total" -le 20000 ] || missing "only the newest 20000 of $total files"
        # Hash what can run and is not huge.
        head -n 20000 "$TMP/recent_info" > "$TMP/recent_top"
        awk -F "$TAB" '$3 ~ /x/ && $2 < 100000000 { print $1 }' "$TMP/recent_top" | tee "$TMP/recent_programs" | hashes > "$TMP/sha"
        join_on "$TMP/sha" 1 < "$TMP/recent_top"
    }
    collect recently_modified_files "path size mode owner modified changed sha256" recent_files

    suid_files() {
        # /usr is where they belong; elsewhere they are the interesting ones.
        for d in / /tmp /var /home /opt /usr; do
            [ -d "$d" ] && limited 120 find "$d" -xdev \( -path /proc -o -path /sys -o -path "$WORK" -o -path /System/Volumes \) -prune \
                -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null
        done | sort -u > "$TMP/suid"
        describe < "$TMP/suid" > "$TMP/suid_info"
        hashes < "$TMP/suid" > "$TMP/sha"
        join_on "$TMP/sha" 1 < "$TMP/suid_info"
    }
    collect suid_files "path size mode owner modified changed sha256" suid_files

    # That they exist, and since when. Mail and private keys are not copied.
    personal_files() {
        while IFS="$TAB" read -r u h; do
            limited 60 find "$h" -xdev -maxdepth 7 \( -name node_modules -o -name Caches -o -name .cache \) -prune -o -type f \( \
                -name '*.ics' -o -name '*.pst' -o -name '*.ost' -o -name '*.olm' -o -name '*.eml' -o -name '*.emlx' -o -name '*.mbox' -o -name '*.msg' \
                -o -path '*/.ssh/*' \) -print 2>/dev/null
        done < "$TMP/homes" | head -n 20000 | sort -u > "$TMP/personal"
        ls -d /var/mail/* /var/spool/mail/* 2>/dev/null >> "$TMP/personal"
        while read -r f; do
            detail=
            case $f in
                *.ics) kind=calendar; detail=$(grep -aio 'https\{0,1\}://[^[:space:]"<>\\;]*' "$f" 2>/dev/null | sort -u | head -n 3 | tr '\n' ' ') ;;
                */.ssh/*)
                    case $(head -n 1 "$f" 2>/dev/null) in
                        *"PRIVATE KEY"*) kind="ssh private key"
                            if grep -q ENCRYPTED "$f" || { have ssh-keygen && ! ssh-keygen -y -P '' -f "$f" >/dev/null 2>&1 </dev/null; }
                            then detail="protected by a password"; else detail="not protected by a password"; fi ;;
                        ssh-*|ecdsa-*) kind="ssh public key" ;;
                        *) case $f in */known_hosts) kind="ssh known hosts"; detail="$(wc -l < "$f" | tr -d ' ') hosts" ;; *) kind="ssh file" ;; esac ;;
                    esac ;;
                *) kind=mail ;;
            esac
            printf '%s\t%s\t%s\n' "$f" "$kind" "$detail"
        done < "$TMP/personal" > "$TMP/kinds"
        describe < "$TMP/personal" | join_on "$TMP/kinds" 1
    }
    collect personal_files "path size mode owner modified changed kind detail" personal_files

    # What is inside recent archives, by name.
    archive_contents() {
        grep -i '\.\(zip\|jar\|war\|tar\|tgz\|tar\.gz\|tar\.xz\|7z\|rar\)$' "$TMP/recent" > "$TMP/archives"
        [ "$(wc -l < "$TMP/archives")" -le 200 ] || missing "only 200 archives were opened"
        head -n 200 "$TMP/archives" | while read -r f; do
            case $f in
                *.[zZ][iI][pP]|*.jar|*.war)
                    if have unzip; then unzip -Z1 "$f" 2>/dev/null </dev/null
                    elif have bsdtar || $MAC; then tar -tf "$f" 2>/dev/null
                    else missing "no unzip: ZIP files were not opened"; fi ;;
                *.7z|*.rar) missing "7z and rar files are listed only in recently_modified_files" ;;
                *) tar -tf "$f" 2>/dev/null ;;
            esac | head -n 1000 | A=$f awk -v OFS="$TAB" '{ gsub(/\t/, " "); print ENVIRON["A"], $0 }'
        done
    }
    collect archive_contents "archive path" archive_contents

    # Browser databases: pages and downloads. Never passwords or cookies.
    browser_files() {
        while IFS="$TAB" read -r u h; do
            if $MAC; then
                b="$h/Library/Application Support"
                for d in "$b/Google/Chrome" "$b/Microsoft Edge" "$b/BraveSoftware" "$b/Vivaldi" "$b/com.operasoftware.Opera" "$b/Arc" "$b/Chromium" "$b/Firefox" "$h/Library/Safari"; do
                    [ -d "$d" ] && ! ls "$d" >/dev/null 2>&1 && missing "$d is not readable: give Terminal Full Disk Access"
                done
                find "$b/Google/Chrome" "$b/Microsoft Edge" "$b/BraveSoftware" "$b/Vivaldi" "$b/com.operasoftware.Opera" "$b/Arc/User Data" "$b/Chromium" \
                    "$b/Firefox/Profiles" -maxdepth 4 \( -name History -o -name places.sqlite -o -name places.sqlite-wal \) -type f 2>/dev/null
                ls "$h/Library/Safari/History.db" "$h/Library/Safari/History.db-wal" 2>/dev/null
            else
                find "$h/.config/google-chrome" "$h/.config/chromium" "$h/.config/microsoft-edge" "$h/.config/BraveSoftware" "$h/.config/vivaldi" "$h/.config/opera" \
                    "$h/.mozilla/firefox" "$h/.librewolf" "$h/snap/firefox" "$h/snap/chromium" "$h/.var/app" -maxdepth 8 \( -name History -o -name places.sqlite -o -name places.sqlite-wal \) -type f 2>/dev/null
            fi
        done < "$TMP/homes" | sort -u > "$TMP/browsers"
        describe < "$TMP/browsers" | while IFS="$TAB" read -r path size mode owner changed ctime; do
            mkdir -p "$OUT/disk$(dirname "$path")" && cp "$path" "$OUT/disk$path" 2>/dev/null || { missing "$path could not be copied"; continue; }
            printf '%s\t%s\t%s\t%s\n' "$path" "$size" "$owner" "$changed"
        done
    }
    collect copied_artifacts "path size owner modified" browser_files

    # Name of the file and the text, so that nothing depends on the format.
    log_files() {
        for f in "$@"; do
            [ -f "$f" ] || continue
            [ -r "$f" ] || { missing "$f is not readable"; continue; }
            case $f in *.gz) gzip -dc "$f" ;; *.xz) xz -dc "$f" ;; *.bz2) bzip2 -dc "$f" ;; *) cat "$f" ;; esac 2>/dev/null |
                tr '\t' ' ' | sed "s|^|$f$TAB|"
        done
    }
    # Oldest first, so that the newest lines are the ones that are kept.
    oldest_first() { ls -1tr "$@" 2>/dev/null; }
    auth_log() {
        if $MAC; then
            # A day at a time and the newest first, so that a slow Mac loses the
            # oldest day and not the last hours.
            for day in 0 1 2; do
                limited 90 log show --style syslog --info \
                    --start "$(date -v-$((day + 1))d '+%Y-%m-%d %H:%M:%S+0000')" --end "$(date -v-${day}d '+%Y-%m-%d %H:%M:%S+0000')" \
                    --predicate 'process IN {"sshd", "sshd-session", "sudo", "su", "screensharingd", "useradd", "sysadminctl"} OR (process == "opendirectoryd" AND eventMessage CONTAINS[c] "authentication failed")' \
                    2>/dev/null > "$TMP/day$day" || { missing "only the last $((day + 1)) day(s) of the unified log, the oldest one not complete"; break; }
            done
            for day in 2 1 0; do
                [ -f "$TMP/day$day" ] && sed "1d; s/$TAB/ /g; s/^/unified log$TAB/" "$TMP/day$day"
            done | last_lines 50000
            return
        fi
        set -- $(oldest_first /var/log/auth.log* /var/log/secure*)
        : > "$TMP/journal"
        have journalctl && journalctl --no-pager -o short-iso --since "-30 days" SYSLOG_FACILITY=4 + SYSLOG_FACILITY=10 2>/dev/null |
            grep -v '^-- ' | sed "s/^/journal$TAB/" > "$TMP/journal"
        if [ $# -gt 0 ]; then
            log_files "$@" > "$TMP/auth"
            # Lines that are only in the journal: someone may have cleaned the text file.
            awk '{ k = $0; sub(/^.*: */, "", k); match($0, /[^ ]+\[[0-9]+\]: /); k = substr($0, RSTART) }
                FNR == 1 { file++ } file == 1 { seen[k]; next } !(k in seen)' "$TMP/auth" "$TMP/journal"
            cat "$TMP/auth"
        elif [ -s "$TMP/journal" ]; then cat "$TMP/journal"
        else missing "no auth.log, secure or journal"; fi | last_lines 50000
    }
    collect auth_log "file raw" auth_log
    if ! $MAC; then
        syslog_recent() {
            set -- $(oldest_first /var/log/syslog* /var/log/messages*)
            if [ $# -gt 0 ]; then log_files "$@"
            elif have journalctl; then
                journalctl --no-pager -o short-iso --since "-7 days" -p info 2>/dev/null | grep -v '^-- ' | sed "s/^/journal$TAB/"
            else missing "no syslog, messages or journal"; fi | last_lines 50000
        }
        collect syslog_recent "file raw" syslog_recent
        audit_log() {
            set -- $(oldest_first /var/log/audit/audit.log*)
            [ $# -gt 0 ] || { missing "auditd is not in use or its log is not readable"; return; }
            log_files "$@" | grep -E 'type=(EXECVE|SYSCALL|USER_CMD|USER_AUTH|USER_LOGIN|ADD_USER|DEL_USER|ANOM)' | last_lines 50000
        }
        collect audit_log "file raw" audit_log

        web_logs() {
            set -- $(oldest_first /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log)
            log_files "$@" | last_lines 100000
        }
        ls /var/log/nginx /var/log/apache2 /var/log/httpd >/dev/null 2>&1 || have nginx || have apache2 || have httpd &&
            collect web_access_log "file raw" web_logs
    fi

    if $MAC; then
        downloads() {
            while IFS="$TAB" read -r u h; do
                db="$h/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
                [ -f "$db" ] || continue
                sqlite3 -readonly -separator "$TAB" "$db" "select '$u', strftime('%Y-%m-%dT%H:%M:%SZ', LSQuarantineTimeStamp + 978307200, 'unixepoch'),
                    LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineOriginURLString from LSQuarantineEvent order by LSQuarantineTimeStamp" 2>/dev/null ||
                    missing "$db is not readable"
            done < "$TMP/homes"
        }
        collect downloaded_files "user timestamp application url origin" downloads
        protection() {
            printf 'system integrity protection\t%s\n' "$(csrutil status 2>&1)"
            printf 'gatekeeper\t%s\n' "$(spctl --status 2>&1 | tr '\n' ' ')"
            printf 'disk encryption\t%s\n' "$(fdesetup status 2>&1 | head -n 1)"
            printf 'firewall\t%s\n' "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1)"
        }
        collect protection_state "name value" protection
    else
        changed_packages() {
            # Programs that differ from what the package installed ("5" = content).
            if have dpkg; then limited 240 dpkg --verify
            elif have rpm; then limited 240 rpm -Va --nomtime
            else missing "no dpkg or rpm"; return; fi 2>/dev/null |
                awk -v OFS="$TAB" 'substr($1, 3, 1) == "5" && $2 != "c" { flags = $1; sub(/^[^\/]*/, ""); print $0, flags }'
        }
        collect changed_system_files "path flags" changed_packages
    fi
fi

packages() {
    if $MAC; then
        for a in /Applications/*.app /Applications/*/*.app; do
            [ -d "$a" ] && printf '%s\t%s\tapplication\t%s\t%s\n' "$(basename "$a" .app)" \
                "$(plist "$a/Contents/Info.plist" CFBundleShortVersionString)" "$a" "$(modified "$a")"
        done
        for d in /opt/homebrew/Cellar /usr/local/Cellar; do
            for v in "$d"/*/*; do [ -d "$v" ] && printf '%s\t%s\thomebrew\t%s\t\n' "$(basename "$(dirname "$v")")" "$(basename "$v")" "$v"; done
        done
    elif have dpkg-query; then dpkg-query -W -f '${Package}\t${Version}\tdpkg\t\t\n'
    elif have rpm; then rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\trpm\t\t%{INSTALLTIME:date}\n'
    elif have apk; then apk info -v 2>/dev/null | awk -v OFS="$TAB" '{ v = $1; sub(/^.*-[0-9]/, "&", v); n = $1; sub(/-[0-9][^-]*-r[0-9]+$/, "", n); print n, substr($1, length(n) + 2), "apk", "", "" }'
    elif have pacman; then pacman -Q | awk -v OFS="$TAB" '{ print $1, $2, "pacman", "", "" }'
    else missing "no known package manager"; fi
}
collect installed_software "name version source path installed" packages

# ---- File content, for YARA -----------------------------------------------------------

if $FILES; then
    copied_files() {
        mkdir -p "$OUT/files"
        [ -f "$TMP/recent" ] || hunt -type f -mtime -14 | sort -u > "$TMP/recent"
        {   # Running programs outside the system folders, and what starts by itself.
            grep -v '^/\(usr/s\{0,1\}bin\|usr/lib\|usr/libexec\|s\{0,1\}bin\|lib\|System\|snap\|Applications/.*\.app\)/' "$TMP/programs"
            # Recent files that can run, or are scripts by name.
            tr '\n' '\0' < "$TMP/recent" | xargs -0 sh -c 'for f do case $f in
                *.sh|*.py|*.pl|*.rb|*.php|*.jsp|*.jspx|*.asp|*.aspx|*.js|*.jar|*.so|*.dylib|*.ko|*.command|*.scpt|*.bin|*.exe|*.dll|*.ps1) echo "$f" ;;
                *) [ -x "$f" ] && echo "$f" ;; esac; done; true' sh
        } | grep -v '/\(node_modules\|site-packages\|\.git\)/' | sort -u > "$TMP/wanted"
        # The newest first, in case there are too many.
        describe < "$TMP/wanted" | sort -t "$TAB" -k5,5r | awk -F "$TAB" -v max=$((MAX_MB * 1048576)) '$2 > 0 && $2 <= max' > "$TMP/wanted_info"
        total=$(wc -l < "$TMP/wanted_info" | tr -d ' ')
        [ "$total" -le 2000 ] || missing "only 2000 of $total files copied"
        head -n 2000 "$TMP/wanted_info" > "$TMP/wanted_top"
        cut -f1 "$TMP/wanted_top" | hashes > "$TMP/sha"
        join_on "$TMP/sha" 1 < "$TMP/wanted_top" | while IFS="$TAB" read -r path size mode owner changed ctime sha; do
            [ -n "$sha" ] || continue
            # Named after the hash. The scanner reads only known extensions.
            case $path in *.php|*.jsp|*.jspx|*.asp|*.aspx|*.js|*.jar|*.exe|*.dll|*.ps1) ext=${path##*.} ;; *) ext=bin ;; esac
            [ -f "$OUT/files/$sha.$ext" ] || cp "$path" "$OUT/files/$sha.$ext" 2>/dev/null || { missing "$path could not be copied"; continue; }
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$sha.$ext" "$path" "$size" "$sha" "$owner" "$changed"
        done
    }
    collect collected_files_manifest "stored_as original_path size sha256 owner modified" copied_files
fi

# ---- Every file on the disk ---------------------------------------------------------------

if $AUDIT; then
    audit_trail() {
        # With GNU find in one go; elsewhere through stat.
        set -- \( -path /proc -o -path /sys -o -path /dev -o -path "$WORK" -o -path /System/Volumes -o -path /Volumes \) -prune -o -type f
        if find / -maxdepth 0 -printf '' 2>/dev/null; then
            for d in / $(awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|f2fs)$/ && $2 != "/" { print $2 }' /proc/mounts | sort -u); do
                find "$d" -xdev "$@" -printf "%p$TAB%s$TAB%M$TAB%u$TAB%TY-%Tm-%TdT%TH:%TM:%TS$TAB%CY-%Cm-%CdT%CH:%CM:%CS\n" 2>/dev/null
            done | sed "s/\.[0-9]*\($TAB\)/Z\1/g; s/\.[0-9]*$/Z/"
        else find / -xdev "$@" -print 2>/dev/null | describe; fi
    }
    collect audit_trail "path size mode owner modified changed" audit_trail
fi

# ---- Loki-RS: YARA and known-bad lists over files and process memory -------------------------

if [ -n "$LOKI" ] && $SHOW; then
    echo "  loki                     findings of $LOKI/loki$($QUICK && echo ' (process memory only)')"
elif [ -n "$LOKI" ]; then
    echo "  [*] Loki-RS scan. $($QUICK && echo "It takes 10 minutes at most." || echo "This can take an hour or more on a full disk.")"
    # It reads signatures and exclusions from the folder it is started in.
    mkdir -p "$TMP/loki/config" && cp -R "$LOKI/signatures" "$TMP/loki/"
    printf '%s\n' "$WORK" | sed 's/[][\.*^$+?(){}|]/\\&/g; s/^/^/' > "$TMP/loki/config/excludes.cfg"
    set -- --no-tui --no-log --no-html --jsonl "$OUT/loki.jsonl" --folder /
    $QUICK && set -- "$@" --no-fs
    $MAC && note loki partial "macOS does not let a program read the memory of others: process memory was mostly not scanned"
    run_loki() { cd "$TMP/loki" && exec "$LOKI/loki" "$@" > "$TMP/loki_out" 2>&1 </dev/null; }
    if $QUICK; then limited 600 run_loki "$@"; else (run_loki "$@"); fi
    # 2 means that something was found, 143 that the time was up.
    code=$?
    if $QUICK && [ $code = 143 ]; then note loki partial "stopped after 10 minutes, the limit of the quick mode: not every process was scanned"
    elif [ $code != 0 ] && [ $code != 2 ]; then note loki error "Loki-RS stopped with code $code: $(grep . "$TMP/loki_out" | tail -n 1 | tr '\t' ' ' | cut -c1-200)"; fi
    rm -rf "$TMP/loki"
    echo "      $(grep -c '_match"' "$OUT/loki.jsonl" 2>/dev/null) match(es)"
fi

if $SHOW; then
    $FILES && echo "  files/                   copies of programs that run from outside the system folders and of recent programs and scripts, up to $MAX_MB MB"
    exit 0
fi

# ---- Archive ----------------------------------------------------------------------------

rows "artifact status reason" < "$TMP/log" > "$OUT/collection_log.json"

ARCHIVE="$DEST/$NAME.tar.gz"
echo
if ! (cd "$WORK" && tar -czf "$ARCHIVE" "$NAME") || ! gzip -t "$ARCHIVE"; then
    rm -f "$ARCHIVE"
    mv "$OUT" "$DEST/$NAME"
    echo "  [!] The archive could not be written. The results are in $DEST/$NAME" >&2
    exit 1
fi
# Readable by whoever started sudo, and by nobody else.
[ -n "${SUDO_UID:-}" ] && chown "$SUDO_UID:${SUDO_GID:-0}" "$ARCHIVE" 2>/dev/null

echo "  Finished: $ARCHIVE"
echo "  SHA-256:  $(echo "$ARCHIVE" | hashes | cut -f2)"
failed=$(grep -c "${TAB}error${TAB}" "$TMP/log")
[ "$failed" = 0 ] || echo "  [!] $failed artifact(s) could not be collected; the reasons are in collection_log.json"
echo
echo "  Upload it in the IR Platform: Collector > Analyze Collection"
