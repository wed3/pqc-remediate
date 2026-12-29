#!/usr/bin/env bash
# pqc-check.sh - post-quantum (PQC) readiness check and hardening for Linux.
#
# Checks that key exchanges are hybrid post-quantum (ML-KEM + X25519) where the
# platform allows it, and fixes the settings it can fix safely:
#   - OpenSSL: version, ML-KEM groups, system-wide group overrides
#   - OpenSSH: server and client key exchange (mlkem768x25519-sha256)
#   - nginx:   ssl_ecdh_curve / ssl_conf_command (tiered hybrid list)
#   - Apache, Postfix, Exim, Dovecot, HAProxy, OpenVPN, strongSwan,
#     WireGuard, PostgreSQL: checked, with the fix to apply by hand
#   - every listening TCP port: real TLS handshakes, so containers, Java
#     apps and anything else with its own TLS stack are measured too
#   - signatures (SSH host keys, certificates): inventoried independently
#     from key exchange; keys and certificates are never migrated
#
# Default is a read-only audit. --apply changes sshd, the ssh client and
# nginx only, with a backup, a syntax check and a reload; --rollback undoes
# the last --apply.
#
# Usage: pqc-check.sh [--apply | --rollback [RUN_ID]] [--policy hybrid|strict|cnsa]
#                     [--probe HOST:PORT[=SNI][,...]] [--probe-ssh HOST[:PORT][,...]]
#                     [--no-local] [--skip-ports P1,P2] [--quiet] [--no-color]
#                     [--upgrade [--dry-run | --apply]] [--json FILE] [--exit-zero]
#                     [--applications [--json FILE]]
#                     [--remediate nginx|ssh-client|ssh-server --dry-run]
#
# Exit code: 0 = all OK, 1 = warnings, 2 = failures, 3 = usage/runtime error.
# --json FILE writes the results as JSON (see README); --exit-zero returns 0
# whatever the findings (3 still means a usage/runtime error).

set -uo pipefail

VERSION="1.1.0"
ACTION="audit"
UPGRADE=0; DRY_RUN=0; APPLICATIONS=0; APPLICATION_CONFLICT=0; REMEDIATE=""; REMEDIATION_CONFLICT=0
POLICY="hybrid"
ROLLBACK_ID=""
PROBE_TLS=""
PROBE_SSH=""
LOCAL=1
QUIET=0
SKIP_PORTS="22"
STATE_DIR="/var/backups/pqc-check"
TIMEOUT=4

PQ_TLS_RE='MLKEM'                                    # X25519MLKEM768, SecP256r1MLKEM768, ...
PQ_SSH_RE='^(mlkem|sntrup)'                          # mlkem768x25519-sha256, sntrup761x25519-sha512...
NGINX_HYBRID="X25519MLKEM768/X25519:prime256v1"      # tier 1: hybrid; tier 2: classical fallback
# cnsa: ML-KEM-1024 + P-384 hybrid first (CNSA 2.0 level), X25519MLKEM768 kept in the
# same tier for browsers, classical fallback led by P-384
NGINX_CNSA="SecP384r1MLKEM1024:X25519MLKEM768/secp384r1:X25519:prime256v1"
P256_CA_DEADLINE="2027-03-15"   # Chrome 164+ blocks Chrome Root Store chains with any P-256 CA key (root included)
# one line per certificate of `openssl storeutl -noout -text -certs`:
# index|curve|subject key id|authority key id|subject
CA_AWK='/^[0-9]+: Certificate/{n=$1+0; next}
/^ *Subject: /{v=$0; sub(/^ *Subject: */,"",v); s[n]=v}
/NIST CURVE:/{c[n]=$3}
want!=""{v=$0; gsub(/^ *(keyid:)?|[ \t]+$/,"",v); if(want=="s") k[n]=v; else a[n]=v; want=""}
/X509v3 Subject Key Identifier:/{want="s"}
/X509v3 Authority Key Identifier:/{want="a"}
END{for(i=0;i<=n;i++) printf "%d|%s|%s|%s|%s\n",i,c[i],k[i],a[i],s[i]}'

N_OK=0; N_WARN=0; N_FAIL=0; N_FIX=0
JSON_FILE=""; EXIT_ZERO=0; JREC=""; CUR_SECTION=""
RUN_DIR=""

# ---------------------------------------------------------------- output ---

if [[ -t 1 ]]; then C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_FAIL=$'\e[31m'; C_FIX=$'\e[36m'; C_DIM=$'\e[2m'; C_B=$'\e[1m'; C_0=$'\e[0m'
else C_OK=""; C_WARN=""; C_FAIL=""; C_FIX=""; C_DIM=""; C_B=""; C_0=""; fi

section() { CUR_SECTION="$*"; [[ $QUIET -eq 1 ]] || printf '\n%s== %s ==%s\n' "$C_B" "$*" "$C_0"; }
ok()   { rec OK "$*"; N_OK=$((N_OK+1));     [[ $QUIET -eq 1 ]] || printf '  %s[ OK ]%s %s\n' "$C_OK" "$C_0" "$*"; }
info() { rec INFO "$*";                        [[ $QUIET -eq 1 ]] || printf '  %s[INFO]%s %s\n' "$C_DIM" "$C_0" "$*"; }
warn() { rec WARN "$*"; N_WARN=$((N_WARN+1)); printf '  %s[WARN]%s %s\n' "$C_WARN" "$C_0" "$*"; }
fail() { rec FAIL "$*"; N_FAIL=$((N_FAIL+1)); printf '  %s[FAIL]%s %s\n' "$C_FAIL" "$C_0" "$*"; }
fix()  { rec FIX "$*"; N_FIX=$((N_FIX+1));   printf '  %s[FIX ]%s %s\n' "$C_FIX" "$C_0" "$*"; }
ARCH_FAMILY=0
hint() {
  if (( ARCH_FAMILY )) && [[ $* == *upgrade* ]]; then
    set -- "Arch partial upgrades are unsupported; use your normal full-system upgrade procedure and rerun the audit"
  fi
  rec HINT "$*";                        [[ $QUIET -eq 1 ]] || printf '         %s-> %s%s\n' "$C_DIM" "$*" "$C_0"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 3; }

# JSON: one record per line (status, section, message), separated by \037
rec() { [ -n "$JREC" ] || return 0; printf '%s\037%s\037%s\n' "$1" "$CUR_SECTION" "$(printf '%s' "$2" | tr '\n\t' '  ')" >>"$JREC"; }
negotiation() {
  local algorithm=${2:-unknown} family=unknown
  case $algorithm in
    mlkem768x25519-sha256|mlkem768nistp256-sha256|X25519MLKEM768|SecP384r1MLKEM1024) family=hybrid_mlkem ;;
    sntrup761x25519-sha512|sntrup761x25519-sha512@openssh.com) family=hybrid_sntrup ;;
    curve25519-*|ecdh-sha2-*|diffie-hellman-*|X25519|X448|P-256|P-384|P-521) family=classical_only ;;
    *) algorithm=unknown ;;
  esac
  rec "KEX:$1:$algorithm:$family:$3" "$4"
  info "$4: negotiated $algorithm ($family), enforcement $3"
}
write_json() {
  [ -n "$JSON_FILE" ] || return 0
  local destination
  destination=$(mktemp -- "$JSON_FILE.tmp.XXXXXXXX") || die "cannot create JSON report"
  _h=$(hostname -f 2>/dev/null || hostname)
  awk -v FS="$(printf '\037')" -v host="$_h" -v date="$(date -u +%Y-%m-%dT%H:%M:%SZ)" -v os="linux" \
      -v ver="$VERSION" -v pol="$POLICY" -v mode="$ACTION" -v rc="$1" \
      -v nok="$N_OK" -v nw="$N_WARN" -v nf="$N_FAIL" -v nx="$N_FIX" '
    function esc(v) { gsub(/\\/, "\\\\", v); gsub(/"/, "\\\"", v); gsub(/[[:cntrl:]]/, " ", v); return "\"" v "\"" }
    $1 ~ /^KEX:/ {
      split($1, a, ":")
      live[++m] = "{\"protocol\":" esc(a[2]) ",\"algorithm\":" esc(a[3]) ",\"family\":" esc(a[4]) ",\"enforcement\":" esc(a[5]) ",\"endpoint\":" esc($3) "}"
      next
    }
    $1 ~ /^SIGNATURE:/ {
      split($1, a, ":")
      signatures[++ns] = "{\"protocol\":" esc(a[2]) ",\"role\":" esc(a[2] == "ssh" ? "host_key" : "handshake") ",\"algorithm\":" esc(a[3]) ",\"status\":" esc(a[3] == "unknown" ? "unknown" : "observed") ",\"endpoint\":" esc($3) ",\"successful_user_authentication\":\"not_tested\"}"
      next
    }
    $1 == "HINT" { if (n) h[n] = (h[n] == "" ? $3 : h[n] "; " $3); next }
    { n++; st[n] = $1; se[n] = $2; ms[n] = $3 }
    END {
      printf "{\n  \"tool\": \"pqc-check\",\n  \"version\": %s,\n  \"os\": %s,\n  \"host\": %s,\n  \"date\": %s,\n", esc(ver), esc(os), esc(host), esc(date)
      printf "  \"policy\": %s,\n  \"mode\": %s,\n  \"exit_code\": %d,\n", esc(pol), esc(mode), rc
      printf "  \"summary\": {\"ok\": %d, \"warnings\": %d, \"failures\": %d, \"fixes\": %d},\n  \"checks\": [", nok, nw, nf, nx
      for (i = 1; i <= n; i++) {
        printf "%s\n    {\"status\": %s, \"section\": %s, \"message\": %s", (i > 1 ? "," : ""), esc(st[i]), esc(se[i]), esc(ms[i])
        if (h[i] != "") printf ", \"hint\": %s", esc(h[i])
        printf "}"
      }
      printf "%s],\n  \"negotiations\": [", (n ? "\n  " : "")
      for (i = 1; i <= m; i++) printf "%s%s", (i>1 ? "," : ""), live[i]
      printf "],\n  \"authentication_observations\": ["
      for (i = 1; i <= ns; i++) printf "%s%s", (i>1 ? "," : ""), signatures[i]
      print "]}"
    }' "$JREC" >"$destination" && mv -fT -- "$destination" "$JSON_FILE" || {
      rm -f -- "$destination"
      die "cannot write $JSON_FILE"
    }
}

usage() { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

# --------------------------------------------------------------- helpers ---

have() { command -v "$1" >/dev/null 2>&1; }
# ver_ge A B: true when version A >= B
ver_ge() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]; }
is_root() { [[ $(id -u) -eq 0 ]]; }
re_escape() { printf '%s' "$1" | sed 's/[][\.*^$?+(){}|/]/\\&/g'; }

OPENSSL_BIN=""; OPENSSL_VER=""; OPENSSL_PQ=0
detect_openssl() {
  OPENSSL_BIN=$(command -v openssl || true)
  [[ -n $OPENSSL_BIN ]] || return
  local v; v=$("$OPENSSL_BIN" version 2>/dev/null)
  if [[ $v == OpenSSL* ]]; then
    OPENSSL_VER=$(awk '{print $2}' <<<"$v"); OPENSSL_VER=${OPENSSL_VER%%[-a-z]*}
    local groups; groups=$("$OPENSSL_BIN" list -tls1_3 -tls-groups 2>/dev/null)
    if ver_ge "$OPENSSL_VER" 3.5.0 && [[ $groups =~ $PQ_TLS_RE ]]; then OPENSSL_PQ=1; fi
  fi
}

# Backups and manifest for --rollback.
begin_change() {
  [[ -n $RUN_DIR ]] && return
  RUN_DIR="$STATE_DIR/$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$RUN_DIR/files" || die "cannot create $RUN_DIR"
  chmod 700 "$STATE_DIR" "$RUN_DIR"
}
backup_file() {   # backup_file PATH: remember the original (or its absence)
  begin_change
  local f=$1
  grep -qxF -- "modified	$f" "$RUN_DIR/manifest" 2>/dev/null && return
  grep -qxF -- "created	$f" "$RUN_DIR/manifest" 2>/dev/null && return
  if [[ -e $f ]]; then
    mkdir -p "$RUN_DIR/files$(dirname "$f")"
    cp -p -- "$f" "$RUN_DIR/files$f"
    printf 'modified\t%s\n' "$f" >>"$RUN_DIR/manifest"
  else
    printf 'created\t%s\n' "$f" >>"$RUN_DIR/manifest"
  fi
}
note_service() { begin_change; grep -qxF "service	$1" "$RUN_DIR/manifest" 2>/dev/null || printf 'service\t%s\n' "$1" >>"$RUN_DIR/manifest"; }
restore_files() {  # restore_files RUN_DIR [PATH...]: restore all (or the given) files of a run
  local dir=$1; shift
  local kind path
  while IFS=$'\t' read -r kind path; do
    if [[ $# -gt 0 ]]; then local want=0 a; for a in "$@"; do [[ $a == "$path" ]] && want=1; done; [[ $want -eq 1 ]] || continue; fi
    case $kind in
      modified) cp -p -- "$dir/files$path" "$path" ;;
      created)  rm -f -- "$path" ;;
    esac
  done <"$dir/manifest"
}

reload_service() {   # reload_service sshd|nginx
  case $1 in
    sshd)
      if have systemctl; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
      else service ssh reload 2>/dev/null || service sshd reload 2>/dev/null; fi ;;
    nginx)
      if have systemctl && systemctl is-active -q nginx; then systemctl reload nginx
      else nginx -s reload; fi ;;
  esac
}

# --------------------------------------------------------------- probes ----

STARTTLS_FOR_PORT() {
  case $1 in
    25|587) echo smtp ;; 110) echo pop3 ;; 143) echo imap ;; 21) echo ftp ;;
    5432) echo postgres ;; 3306) echo mysql ;; 389) echo ldap ;; 5222) echo xmpp ;; 4190) echo sieve ;;
    *) echo "" ;;
  esac
}

# tls_handshake HOST PORT GROUPS [SNI] -> prints "PROTO GROUP" or nothing
tls_handshake() {
  local host=$1 port=$2 groups=$3 sni=${4:-} st out proto grp
  st=$(STARTTLS_FOR_PORT "$port")
  local args=(-brief -connect "$host:$port" -groups "$groups")
  [[ -z $sni && ! $host =~ ^[][0-9.:]+$ ]] && sni=$host
  [[ -n $sni ]] && args+=(-servername "$sni")
  [[ -n $st ]] && args+=(-starttls "$st")
  out=$(timeout "$TIMEOUT" "$OPENSSL_BIN" s_client "${args[@]}" </dev/null 2>&1)
  proto=$(sed -n 's/^Protocol version: *//p' <<<"$out" | head -n1)
  [[ -z $proto ]] && return 0
  grp=$(sed -n 's/^Negotiated TLS1.3 group: *//p' <<<"$out" | head -n1)
  [[ -z $grp || $grp == "<NULL>" ]] && grp=$(sed -n 's/^\(Peer\|Server\) Temp Key: *\(ECDH, \)\{0,1\}\([^,]*\).*/\3/p' <<<"$out" | head -n1)
  echo "$proto ${grp:-?}"
}

# Loopback-only listeners never put traffic on the wire: report, don't count.
PROBE_LOOPBACK=0
pfail() { if [[ $PROBE_LOOPBACK -eq 1 ]]; then info "$* [loopback only, not exposed]"; else fail "$@"; fi; }
pwarn() { if [[ $PROBE_LOOPBACK -eq 1 ]]; then info "$* [loopback only, not exposed]"; else warn "$@"; fi; }

# probe_tls HOST PORT LABEL [SNI]: classify one TLS endpoint, then run tls_extras
probe_tls() { probe_tls_main "$@" || return 1; tls_extras "$1" "$2" "$PROBE_SNI"; return 0; }
PROBE_SNI=""
# probe_tls_main HOST PORT LABEL [SNI]
# A server that rejects handshakes without SNI (nginx ssl_reject_handshake) is
# retried with the SNI names in $SNI_CANDIDATES.
SNI_CANDIDATES=""
probe_tls_main() {
  local host=$1 port=$2 label=${3:-$1:$2} sni=${4:-} r1 r2 r3 c
  PROBE_SNI=$sni
  r1=$(tls_handshake "$host" "$port" "X25519MLKEM768:X25519:prime256v1:secp384r1" "$sni")   # modern client, PQ first
  if [[ -z $r1 && -z $sni ]]; then
    for c in $SNI_CANDIDATES; do
      r1=$(tls_handshake "$host" "$port" "X25519MLKEM768:X25519:prime256v1:secp384r1" "$c")
      [[ -n $r1 ]] && { sni=$c; PROBE_SNI=$c; label+=" sni=$c"; break; }
    done
  fi
  if [[ -z $r1 ]]; then
    # maybe the server refuses some group in our list: try classical only
    r3=$(tls_handshake "$host" "$port" "X25519:prime256v1:secp384r1" "$sni")
    [[ -z $r3 ]] && return 1                                                          # not TLS
    if [[ ${r3#* } == "?" ]]; then negotiation tls unknown unknown "$label"; pwarn "$label: TLS group unknown"; return 0; fi
    negotiation tls "${r3#* }" classical_accepted "$label"
    if [[ $r3 == TLSv1.3* ]]; then pfail "$label: TLS 1.3, classical key exchange only (${r3#* })"
    else pfail "$label: ${r3%% *} only, no TLS 1.3, classical key exchange (${r3#* })"; fi
    return 0
  fi
  if [[ ${r1#* } =~ $PQ_TLS_RE ]]; then
    r2=$(tls_handshake "$host" "$port" "*X25519:*X25519MLKEM768" "$sni")                     # client that prefers X25519
    if [[ ${r2#* } =~ $PQ_TLS_RE ]]; then
      if [[ $POLICY == strict ]]; then
        r3=$(tls_handshake "$host" "$port" "X25519:prime256v1:secp384r1" "$sni")
        if [[ -n $r3 ]]; then negotiation tls "${r1#* }" classical_accepted "$label"; pwarn "$label: hybrid PQ preferred, classical clients still accepted (${r3#* })"; return 0; fi
      fi
      negotiation tls "${r1#* }" hybrid_preferred "$label"
      ok "$label: ${r1%% *}, hybrid PQ preferred (${r1#* })"
    else
      if [[ -z $r2 ]]; then
        negotiation tls "${r1#* }" unknown "$label"
        pwarn "$label: hybrid negotiated, preference unknown"
        return 0
      fi
      negotiation tls "${r1#* }" classical_accepted "$label"
      pwarn "$label: hybrid PQ accepted but not enforced: a client preferring X25519 gets ${r2#* }"
      hint "server group list should put the hybrid in its own tier, e.g. $NGINX_HYBRID"
    fi
  elif [[ ${r1#* } == "?" ]]; then
    negotiation tls unknown unknown "$label"
    pwarn "$label: TLS group unknown"
  elif [[ $r1 == TLSv1.3* ]]; then
    negotiation tls "${r1#* }" classical_accepted "$label"
    pfail "$label: TLS 1.3, classical key exchange only (${r1#* })"
  else
    negotiation tls "${r1#* }" classical_accepted "$label"
    pfail "$label: ${r1%% *} only, no TLS 1.3, classical key exchange (${r1#* })"
  fi
  return 0
}

# tls_extras HOST PORT SNI: legacy protocols, CNSA-level hybrid, CA keys in the served chain
tls_extras() {
  local host=$1 port=$2 sni=$3 st args out v
  st=$(STARTTLS_FOR_PORT "$port")
  args=(-connect "$host:$port"); [[ -n $sni ]] && args+=(-servername "$sni"); [[ -n $st ]] && args+=(-starttls "$st")
  for v in tls1 tls1_1; do
    out=$(timeout "$TIMEOUT" "$OPENSSL_BIN" s_client -brief "${args[@]}" "-$v" -cipher 'DEFAULT:@SECLEVEL=0' </dev/null 2>&1)
    if grep -q '^Protocol version: TLSv1\(\.1\)\{0,1\}$' <<<"$out"; then pwarn "  ${v/_/.} still accepted: obsolete, disable it"; fi
  done
  out=$(tls_handshake "$host" "$port" "SecP384r1MLKEM1024" "$sni")
  if [[ -n $out ]]; then [[ $POLICY == cnsa ]] && ok "  SecP384r1MLKEM1024 (ML-KEM-1024 + P-384, CNSA 2.0 level) accepted"
  elif [[ $POLICY == cnsa ]]; then pwarn "  SecP384r1MLKEM1024 (ML-KEM-1024 + P-384) not accepted"; hint "group list: $NGINX_CNSA"; fi
  # CA keys: the CAs the server sends (leaf excluded), plus the root the chain ends
  # at in the local trust store, which servers usually don't send
  local full tmp certs vrc i curve ski aki subj tski taki root ca signature digest scheme metadata p256=()
  full=$(timeout "$TIMEOUT" "$OPENSSL_BIN" s_client -showcerts "${args[@]}" </dev/null 2>/dev/null)
  signature=$(sed -n 's/^Peer signature type: *//p' <<<"$full" | head -n1)
  digest=$(sed -n 's/^Peer signing digest: *//p' <<<"$full" | head -n1)
  scheme=$(sed -n 's/^Peer signature scheme: *//p' <<<"$full" | head -n1)
  rec "SIGNATURE:tls:${scheme:-unknown}" "$host:$port"
  info "$host:$port: TLS handshake signature scheme: ${scheme:-unknown}; peer signature type: ${signature:-unavailable}; digest: ${digest:-unavailable}"

  tmp=$(mktemp) || return
  sed -n '/-BEGIN CERTIFICATE-/,/-END CERTIFICATE-/p' <<<"$full" >"$tmp"
  metadata=$("$OPENSSL_BIN" storeutl -noout -text -certs "$tmp" 2>/dev/null)
  if [[ -x /usr/bin/python3 ]]; then
    printf '%s' "$metadata" >"$tmp"
    while IFS= read -r signature; do info "$host:$port: served certificate (leaf then chain): $signature"; done < <(
      ACTION=certificate_text REMEDIATE="$tmp" JSON_FILE="" dependency_planner
    )
  fi
  certs=$(awk "$CA_AWK" <<<"$metadata" | awk -F'|' '$5!=""')
  rm -f "$tmp"
  [[ -z $certs ]] && return 0
  vrc=$(sed -n 's/^ *Verify return code: \([0-9]*\).*/\1/p' <<<"$full" | tail -n1)
  while IFS='|' read -r i curve ski aki subj; do
    [[ $i -ge 1 && $curve == P-256 ]] && p256+=("$subj")
    tski=$ski; taki=$aki
  done <<<"$certs"
  if [[ -n $taki && $taki != "$tski" ]]; then           # top certificate is not a root
    load_roots
    root=$(awk -F'|' -v k="$taki" '$3==k {print $5; exit}' <<<"$ROOTS_P256")
    [[ -n $root ]] && p256+=("$root, root from the local trust store")
  fi
  for ca in ${p256[@]+"${p256[@]}"}; do
    if [[ $vrc == 0 ]]; then
      pfail "  chain has a P-256 CA key ($ca): Chrome 164+ blocks it from $P256_CA_DEADLINE"
    else
      pwarn "  chain has a P-256 CA key ($ca), not trusted by this host: a private CA is not concerned; a public one is blocked by Chrome 164+ from $P256_CA_DEADLINE"
    fi
    hint "use a chain whose CA keys, root included, are P-384 or RSA-3072+ (e.g. Let's Encrypt YE1 > Root YE > ISRG Root X2)"
  done
}

# Public P-256 roots of the local trust store (Mozilla/Debian bundle ~ Chrome Root Store),
# loaded once: "index|curve|SKI|AKI|subject" lines
ROOTS_P256=""; ROOTS_LOADED=0
load_roots() {
  [[ $ROOTS_LOADED -eq 1 ]] && return 0
  ROOTS_LOADED=1
  local d f; d=$("$OPENSSL_BIN" version -d 2>/dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"/\1/p')
  for f in "${SSL_CERT_FILE:-}" "$d/cert.pem" /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    [[ -n $f && -s $f ]] || continue
    ROOTS_P256=$("$OPENSSL_BIN" storeutl -noout -text -certs "$f" 2>/dev/null | awk "$CA_AWK" | awk -F'|' '$2=="P-256" && $3!=""')
    return 0
  done
}
# probe_ssh HOST PORT LABEL
probe_ssh() {
  local host=$1 port=$2 label=${3:-ssh://$1:$2} out kex srv classic host_algorithm
  local base=(-vv -F /dev/null -o IdentityAgent=none -o IdentitiesOnly=yes -o IdentityFile=none -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no
              -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout="$TIMEOUT"
              -o LogLevel=DEBUG2 -p "$port")
  out=$(timeout $((TIMEOUT+2)) ssh "${base[@]}" "pqc-probe@$host" true 2>&1)
  # OpenSSH debug output uses CRLF even when redirected to a pipe.
  out=${out//$'\r'/}
  srv=$(sed -n '/peer server KEXINIT proposal/{n;s/^debug2: KEX algorithms: //p;}' <<<"$out" | head -n1)
  kex=$(sed -n 's/^debug1: kex: algorithm: //p' <<<"$out" | head -n1)
  # An algorithm selection before NEWKEYS can still be followed by failure.
  [[ $out == *"debug1: SSH2_MSG_NEWKEYS received"* ]] || kex=""
  host_algorithm=unknown
  if [[ $out == *"debug1: SSH2_MSG_NEWKEYS received"* ]]; then
    host_algorithm=$(sed -n 's/^debug1: kex: host key algorithm: //p' <<<"$out" | head -n1)
  fi
  rec "SIGNATURE:ssh:${host_algorithm:-unknown}" "$label"
  info "$label: observed host key algorithm: ${host_algorithm:-unknown}; successful user authentication: not tested (disabled)"

  if [[ -z $srv ]]; then negotiation ssh unknown unknown "$label"; info "$label: no SSH answer"; return; fi
  if [[ ,$srv, == *,mlkem768x25519-sha256,* ]]; then
    if [[ $POLICY == strict ]]; then
      classic=$(timeout $((TIMEOUT+2)) ssh "${base[@]}" -o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256 "pqc-probe@$host" true 2>&1)
      if [[ $classic == *"no matching key exchange method"* ]]; then
        negotiation ssh "$kex" classical_rejected "$label"
      elif [[ $classic == *"debug1: SSH2_MSG_NEWKEYS received"* ]]; then
        negotiation ssh "$kex" classical_accepted "$label"
        warn "$label: ML-KEM offered, classical key exchange still accepted"; return
      else
        negotiation ssh "$kex" unknown "$label"
        warn "$label: classical rejection unverified"; return
      fi
    else
      negotiation ssh "$kex" unknown "$label"
    fi
    if [[ $kex == mlkem768x25519-sha256 ]]; then ok "$label: ML-KEM hybrid negotiated"
    else warn "$label: ML-KEM offered, negotiation unverified or different"; fi
  elif [[ ,$srv, == *,sntrup761x25519-sha512* ]]; then
    negotiation ssh "$kex" unknown "$label"
    warn "$label: only sntrup761x25519 (NTRU Prime hybrid, not FIPS 203 ML-KEM); server OpenSSH < 9.9"
  else
    negotiation ssh "$kex" unknown "$label"
    fail "$label: no PQ key exchange offered (server: ${srv%%,ext-info*})"
  fi
}

# cve_backported CVE: true when the distribution's OpenSSL package changelog names the fix
# (Debian/Ubuntu and RHEL patch without changing the upstream version number)
cve_backported() {
  local f
  for f in /usr/share/doc/libssl3t64/changelog.Debian.gz /usr/share/doc/libssl3/changelog.Debian.gz /usr/share/doc/openssl/changelog.Debian.gz; do
    [[ -f $f ]] && zgrep -q -- "$1" "$f" 2>/dev/null && return 0
  done
  have rpm && rpm -q --changelog openssl-libs 2>/dev/null | grep -q -- "$1" && return 0
  return 1
}

# listening TCP sockets -> "addr port" lines (wildcards mapped to loopback)
listening_ports() {
  ss -Hltn 2>/dev/null | awk '{print $4}' | while read -r a; do
    local port=${a##*:} addr=${a%:*}
    addr=${addr#[}; addr=${addr%]}; addr=${addr%%%*}
    addr=${addr#::ffff:}            # IPv4-mapped (Java/Node dual-stack sockets): probe the IPv4 address
    local scope=exposed
    case $addr in '*'|0.0.0.0|::) addr=127.0.0.1 ;; 127.*|::1) scope=loopback ;; esac
    echo "$addr $port $scope"
  done | sort -u -k2,2n -k1,1
}

# ---------------------------------------------------------------- checks ---

check_platform() {
  section "Platform"
  local os="unknown"
  if [[ -r /etc/os-release ]] && (. /etc/os-release; [[ $ID == arch || " ${ID_LIKE:-} " == *" arch "* ]]); then
    ARCH_FAMILY=1
    info "Arch rolling release: partial upgrades are unsupported; use your normal full-system upgrade procedure and rerun the audit"
  fi
  [[ -r /etc/os-release ]] && os=$(. /etc/os-release; echo "${PRETTY_NAME:-$ID}")
  info "$(hostname) - $os - kernel $(uname -r) - pqc-check $VERSION, policy $POLICY, mode $ACTION"
  is_root || info "not running as root: sshd -T, service configs and --apply need root"
}

check_openssl() {
  section "OpenSSL"
  if [[ -z $OPENSSL_BIN ]]; then fail "openssl not found"; return; fi
  local v; v=$("$OPENSSL_BIN" version)
  if [[ $v != OpenSSL* ]]; then fail "$v: not OpenSSL, no ML-KEM support check possible"; return; fi
  if ! ver_ge "$OPENSSL_VER" 3.5.0; then
    fail "$v: ML-KEM (FIPS 203) needs OpenSSL >= 3.5; TLS here can only be classical"
    hint "upgrade the distribution (e.g. Debian 13, Ubuntu 26.04, RHEL 9.8/10) or build services against OpenSSL 3.5+"
    return
  fi
  if [[ $OPENSSL_PQ -eq 1 ]]; then
    ok "$v, TLS groups: $("$OPENSSL_BIN" list -tls1_3 -tls-groups 2>/dev/null | tr ':' '\n' | grep "$PQ_TLS_RE" | paste -sd' ')"
  else
    fail "$v: no ML-KEM TLS group available (provider disabled?)"
  fi
  if ! ver_ge "$OPENSSL_VER" 3.5.6 || { ver_ge "$OPENSSL_VER" 3.6.0 && ! ver_ge "$OPENSSL_VER" 3.6.2; }; then
    if cve_backported CVE-2026-2673; then
      ok "OpenSSL $OPENSSL_VER: CVE-2026-2673 fixed by the distribution (backported patch in the package changelog)"
    else
      warn "OpenSSL $OPENSSL_VER: CVE-2026-2673, a group list that uses DEFAULT loses its hybrid tier"
      hint "upgrade to 3.5.6+ / 3.6.2+, or list the groups explicitly (the live probes show the effect)"
    fi
  fi
  # system-wide overrides that would drop the hybrid group for every app
  local dir cnf lines
  dir=$("$OPENSSL_BIN" version -d | sed 's/^OPENSSLDIR: "\(.*\)"/\1/')
  for cnf in "$dir/openssl.cnf" /etc/crypto-policies/back-ends/opensslcnf.config; do
    [[ -r $cnf ]] || continue
    lines=$(grep -iE '^[[:space:]]*(Groups|Curves)[[:space:]]*=' "$cnf" || true)
    [[ -z $lines ]] && continue
    if grep -q "$PQ_TLS_RE" <<<"$lines"; then ok "$cnf sets groups, hybrid included: $(echo $lines)"
    else fail "$cnf restricts TLS groups for all apps without ML-KEM: $(echo $lines)"
         hint "add X25519MLKEM768 first (or remove the line to use OpenSSL's defaults)"; fi
  done
  if have update-crypto-policies; then
    info "crypto policy: $(update-crypto-policies --show 2>/dev/null)"
  fi
}

ssh_pq_list() {   # PQ kex this OpenSSH supports, in preference order
  local all; all=$(ssh -Q kex 2>/dev/null)
  for k in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
    grep -qxF "$k" <<<"$all" && echo "$k"
  done
}

authentication_details() {
  [[ -x /usr/bin/python3 ]] || { info "authentication: unavailable (Python 3 required)"; return; }
  local detail
  while IFS= read -r detail; do info "$detail"; done < <(
    ACTION=authentication_details REMEDIATE="$1" JSON_FILE="" dependency_planner
  )
}

check_sshd() {
  section "OpenSSH server"
  local sshd; sshd=$(command -v sshd || ls /usr/sbin/sshd 2>/dev/null || true)
  if [[ -z $sshd ]]; then info "sshd not installed"; return; fi
  info "$(ssh -V 2>&1)"
  authentication_details ssh-server
  if ! is_root; then info "sshd -T validation unavailable without host key permissions; see authentication configuration source"; return; fi
  local eff pq classical
  eff=$("$sshd" -T 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  [[ -n $eff ]] || { fail "sshd -T failed, cannot read the effective configuration"; return; }
  pq=$(tr ',' '\n' <<<"$eff" | grep -E "$PQ_SSH_RE" | paste -sd, -)
  classical=$(tr ',' '\n' <<<"$eff" | grep -vE "$PQ_SSH_RE" | paste -sd, -)
  local status=ok
  if [[ ,$pq, == *,mlkem768x25519-sha256,* ]]; then
    if [[ $POLICY == strict && -n $classical ]]; then warn "ML-KEM offered, but classical kex still accepted: $classical"; status=fix
    else ok "key exchange: $eff"; fi
  elif [[ -n $pq ]]; then
    warn "only $pq offered (NTRU Prime, not ML-KEM): OpenSSH 9.9+ adds mlkem768x25519-sha256"
    [[ $POLICY == strict && -n $classical ]] && status=fix
  else
    fail "no PQ key exchange accepted: $eff"; status=fix
  fi
  [[ $status == fix && $ACTION == apply ]] && apply_sshd "$sshd" "$eff"
  [[ $status == fix && $ACTION == audit ]] && hint "run with --apply to fix"
}

apply_sshd() {
  local sshd=$1 eff=$2 want pq conf
  pq=$(ssh_pq_list | paste -sd, -)
  [[ -n $pq ]] || { fail "this OpenSSH has no PQ key exchange"; hint "upgrade OpenSSH first"; return; }
  if [[ $POLICY == strict ]]; then want=$pq
  else want=$(printf '%s\n' "${pq//,/$'\n'}" "${eff//,/$'\n'}" | awk 'NF && !seen[$0]++' | paste -sd, -); fi
  if grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    conf=/etc/ssh/sshd_config.d/00-pqc.conf
    backup_file "$conf"
    printf '# Managed by pqc-check.sh (policy %s): hybrid post-quantum key exchange\nKexAlgorithms %s\n' "$POLICY" "$want" >"$conf"
  else
    conf=/etc/ssh/sshd_config
    backup_file "$conf"
    sed -i '/^# BEGIN pqc-check/,/^# END pqc-check/d' "$conf"
    sed -i "1i # BEGIN pqc-check (policy $POLICY)\nKexAlgorithms $want\n# END pqc-check" "$conf"
  fi
  if ! "$sshd" -t 2>/dev/null; then
    restore_files "$RUN_DIR" "$conf"; fail "sshd -t rejected the change, restored $conf"; return
  fi
  local got; got=$("$sshd" -T 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  if [[ $got != "$want" ]]; then
    restore_files "$RUN_DIR" "$conf"
    fail "another KexAlgorithms line takes precedence, restored $conf: $(grep -rilE '^[[:space:]]*KexAlgorithms' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null | paste -sd' ')"
    return
  fi
  note_service sshd
  if reload_service sshd; then fix "sshd: KexAlgorithms $want ($conf, reloaded; open sessions are kept)"
  else fail "sshd reload failed; config is valid, reload by hand"; fi
}

check_ssh_client() {
  section "OpenSSH client"
  have ssh || { info "ssh client not installed"; return; }
  authentication_details ssh-client
  local eff first pq
  eff=$(ssh -G pqc-check.invalid 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  first=${eff%%,*}
  pq=$(ssh_pq_list | head -n1)
  if [[ -z $pq ]]; then fail "this ssh client has no PQ key exchange ($(ssh -V 2>&1))"; return; fi
  if [[ $first =~ $PQ_SSH_RE ]]; then
    if [[ $first != "$pq" ]]; then warn "client offers $first first, $pq is available"
    else ok "client offers $first first"; return; fi
  elif [[ ,$eff, == *,$pq,* ]]; then warn "client offers $first before $pq"
  else fail "client does not offer any PQ key exchange: $eff"; fi
  if [[ $ACTION == apply ]] && is_root && [[ -d /etc/ssh/ssh_config.d ]]; then
    local want conf=/etc/ssh/ssh_config.d/00-pqc.conf
    want=$(printf '%s\n' "$(ssh_pq_list)" "${eff//,/$'\n'}" | awk 'NF && !seen[$0]++' | paste -sd, -)
    backup_file "$conf"
    printf '# Managed by pqc-check.sh: prefer hybrid post-quantum key exchange\nHost *\n    KexAlgorithms %s\n' "$want" >"$conf"
    if [[ $(ssh -G pqc-check.invalid 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}') == "$want" ]]; then
      fix "ssh client: PQ key exchange preferred ($conf)"
    else restore_files "$RUN_DIR" "$conf"; fail "another KexAlgorithms (~/.ssh/config or ssh_config) takes precedence, restored"; fi
  else hint "client fix: KexAlgorithms $pq,... in ssh_config (--apply does it in /etc/ssh/ssh_config.d)"; fi
}

# nginx: classify one group value
nginx_value_state() {   # -> ok | notier | classical
  local v=$1
  [[ $v == auto ]] && { echo ok; return; }
  [[ $v =~ $PQ_TLS_RE ]] || { echo classical; return; }
  [[ $POLICY == cnsa && $v != *SecP384r1MLKEM1024* ]] && { echo notier; return; }
  # first tier must contain only hybrid groups
  local tier1=${v%%/*}
  [[ $v == */* ]] || tier1=$v
  if [[ $v == */* ]] && ! tr ':' '\n' <<<"${tier1//\?/}" | grep -vq "$PQ_TLS_RE"; then echo ok; else echo notier; fi
}

check_nginx() {
  section "nginx"
  have nginx || { info "nginx not installed"; return; }
  local V lib dump
  V=$(nginx -V 2>&1)
  lib=$(sed -n 's/.*running with OpenSSL \([0-9.]*\).*/\1/p' <<<"$V" | head -n1)
  [[ -z $lib ]] && lib=$(sed -n 's/.*built with OpenSSL \([0-9.]*\).*/\1/p' <<<"$V" | head -n1)
  info "$(head -n1 <<<"$V"), OpenSSL ${lib:-unknown}"
  if ! is_root; then info "nginx -T needs root, config not checked"; return; fi
  dump=$(nginx -T 2>/dev/null) || { fail "nginx -T failed"; return; }
  local file="" line found=0 todo=()
  while IFS= read -r line; do
    if [[ $line =~ ^#\ configuration\ file\ (.*):$ ]]; then file=${BASH_REMATCH[1]}; continue; fi
    line=${line%%#*}
    if [[ $line =~ ^[[:space:]]*ssl_ecdh_curve[[:space:]]+([^;[:space:]]+)[[:space:]]*\; ]] ||
       [[ $line =~ ^[[:space:]]*(proxy_)?ssl_conf_command[[:space:]]+(Groups|Curves)[[:space:]]+([^;[:space:]]+) ]]; then
      local v=${BASH_REMATCH[1]}; [[ $line == *conf_command* ]] && v=${BASH_REMATCH[3]}
      found=1
      case $(nginx_value_state "$v") in
        ok) ok "$file: $(echo $line)" ;;
        notier) if [[ $POLICY == cnsa ]]; then warn "$file: '$v': no ML-KEM-1024 hybrid in the first tier (cnsa)"
                else warn "$file: '$v': hybrid accepted, but a client preferring X25519 gets classical"; fi
                [[ $line == *ssl_ecdh_curve* ]] && todo+=("$file|$v") ;;
        classical) fail "$file: '$v' has no ML-KEM group"
                   [[ $line == *ssl_ecdh_curve* ]] && todo+=("$file|$v") ;;
      esac
    fi
  done <<<"$dump"
  if ! grep -qE '^[[:space:]]*(listen[^;]*ssl|ssl[[:space:]]+on)' <<<"$dump"; then info "no TLS listener configured"; return; fi
  if [[ $found -eq 0 ]]; then
    if [[ -n $lib ]] && ver_ge "$lib" 3.5.0; then ok "no group override: OpenSSL $lib defaults put X25519MLKEM768 in its own tier"
    else fail "nginx uses OpenSSL ${lib:-?}: no ML-KEM possible"; fi
  fi
  [[ ${#todo[@]} -eq 0 ]] && return
  if [[ -n $lib ]] && ! ver_ge "$lib" 3.5.0; then hint "nginx runs with OpenSSL $lib: upgrade first, a hybrid group name would stop nginx"; return; fi
  if [[ $ACTION != apply ]]; then hint "fix: ssl_ecdh_curve $NGINX_HYBRID; (run with --apply)"; return; fi
  local t f old new changed=()
  for t in "${todo[@]}"; do
    f=${t%%|*}; old=${t#*|}
    # keep the existing classical groups as the fallback tier
    if [[ $POLICY == cnsa ]]; then new=$NGINX_CNSA
    else
      new="X25519MLKEM768/$(tr ':/' '\n\n' <<<"${old//\?/}" | grep -vE "$PQ_TLS_RE|^auto$" | awk 'NF && !s[$0]++' | paste -sd: -)"
      [[ $new == */ ]] && new=$NGINX_HYBRID
    fi
    backup_file "$f"
    sed -i -E "s|^([[:space:]]*ssl_ecdh_curve[[:space:]]+)$(re_escape "$old")([[:space:]]*;)|\1${new}\2|" "$f"
    changed+=("$f")
  done
  if nginx -t 2>/dev/null; then
    note_service nginx
    if reload_service nginx; then fix "nginx: ssl_ecdh_curve set to a tiered hybrid list in ${changed[*]} (reloaded)"
    else fail "nginx reload failed"; fi
  else
    restore_files "$RUN_DIR" "${changed[@]}"; fail "nginx -t rejected the change, files restored"
  fi
}

check_other_services() {
  section "Other TLS / VPN services (checked, fix by hand)"
  local any=0 v
  if have apachectl || have apache2ctl || have httpd; then any=1
    v=$(grep -rhiE '^[[:space:]]*SSLOpenSSLConfCmd[[:space:]]+(Groups|Curves)' /etc/apache2 /etc/httpd 2>/dev/null | head -n3)
    if [[ -z $v ]]; then ok "Apache: no group override (OpenSSL defaults)"
    elif grep -q "$PQ_TLS_RE" <<<"$v"; then ok "Apache: $v"
    else fail "Apache: $v"; hint "SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:P-256"; fi
  fi
  if have postconf; then any=1
    v=$(postconf -h tls_eecdh_auto_curves 2>/dev/null)
    info "Postfix $(postconf -h mail_version 2>/dev/null): tls_eecdh_auto_curves = ${v:-<empty>}"
    if [[ -n $v && ! $v =~ $PQ_TLS_RE && $OPENSSL_PQ -ne 1 ]]; then
      info "Postfix: explicit curve list without ML-KEM; irrelevant until OpenSSL >= 3.5, then clear it:"
      hint "postconf -e 'tls_eecdh_auto_curves =' 'tls_ffdhe_auto_groups ='"
    elif [[ -n $v && ! $v =~ $PQ_TLS_RE ]]; then
      warn "Postfix: explicit curve list without ML-KEM, port 25 stays classical"
      hint "cp /etc/postfix/main.cf /etc/postfix/main.cf.before-pqc; postconf -e 'tls_eecdh_auto_curves =' 'tls_ffdhe_auto_groups ='; postfix check && postfix reload"
      hint "never enforce PQ on port 25: some senders would fall back to plaintext"
    fi
  fi
  local exim; exim=$(command -v exim4 || command -v exim || true)
  if [[ -n $exim ]] && is_root; then any=1
    v=$("$exim" -bP tls_eccurve 2>/dev/null | sed 's/^tls_eccurve = //')
    local tlslib; tlslib=OpenSSL; [[ $("$exim" -bV 2>/dev/null) == *GnuTLS* ]] && tlslib=GnuTLS
    if [[ -z $v || $v == auto ]]; then ok "Exim ($tlslib): tls_eccurve = ${v:-auto} (library defaults)"
    elif [[ $v =~ $PQ_TLS_RE ]]; then ok "Exim: tls_eccurve = $v"
    else warn "Exim: tls_eccurve = $v, no ML-KEM"; hint "keep tls_eccurve = auto"; fi
  fi
  if have doveconf; then any=1
    v=$(doveconf -h ssl_curve_list 2>/dev/null)
    if [[ -z $v ]]; then ok "Dovecot: ssl_curve_list unset (library defaults)"
    elif [[ $v =~ $PQ_TLS_RE ]]; then ok "Dovecot: ssl_curve_list = $v"
    else warn "Dovecot: ssl_curve_list = $v"; hint "unset ssl_curve_list"; fi
  fi
  if have haproxy; then any=1
    info "HAProxy: $(haproxy -vv 2>/dev/null | grep -i 'built with' | grep -iE 'ssl|aws-lc' | head -n1)"
    v=$(grep -rhE '^[[:space:]]*(ssl-default-(bind|server)-curves|.*curves )' /etc/haproxy 2>/dev/null | head -n3)
    if [[ -n $v && ! $v =~ $PQ_TLS_RE ]]; then warn "HAProxy: curves without ML-KEM: $(echo $v)"
      hint "ssl-default-bind-curves X25519MLKEM768:X25519:P-256 ; backends: ssl-default-server-curves X25519MLKEM768"
    elif [[ -n $v ]]; then ok "HAProxy: $(echo $v)"; fi
  fi
  if have openvpn; then any=1
    info "OpenVPN: $(openvpn --version 2>/dev/null | head -n1 | cut -c1-80)"
    v=$(grep -rhE '^[[:space:]]*(tls-groups|ecdh-curve)' /etc/openvpn 2>/dev/null | head -n3)
    if [[ -n $v && ! $v =~ $PQ_TLS_RE ]]; then warn "OpenVPN: $(echo $v)"; hint "tls-groups X25519MLKEM768:X25519 (then X25519MLKEM768 only once every client runs OpenVPN 2.7+)"; fi
  fi
  if have swanctl; then any=1
    if grep -rqiE 'ke[0-9]_mlkem|mlkem' /etc/swanctl /etc/strongswan* 2>/dev/null; then ok "strongSwan: ML-KEM proposals present"
    else warn "strongSwan: no ML-KEM proposal"; hint "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768 (strongSwan 6.0+)"; fi
  fi
  if have wg && is_root; then
    local peers nopsk
    peers=$(wg show all preshared-keys 2>/dev/null)
    if [[ -n $peers ]]; then any=1
      nopsk=$(awk '$3=="(none)"' <<<"$peers" | wc -l)
      if [[ $nopsk -gt 0 ]]; then fail "WireGuard: $nopsk peer(s) without PresharedKey: handshake is X25519 only"
        hint "add a PresharedKey per peer (wg genpsk, or Rosenpass for a rotating PQ PSK)"
      else ok "WireGuard: every peer has a PresharedKey"; fi
    fi
  fi
  if have psql && is_root && have runuser && runuser -u postgres -- psql -Atqc 'select 1' >/dev/null 2>&1; then any=1
    local ssl ver; ssl=$(runuser -u postgres -- psql -Atqc 'show ssl'); ver=$(runuser -u postgres -- psql -Atqc 'show server_version_num')
    if [[ $ssl != on ]]; then info "PostgreSQL: ssl = off (only fine for local/unix-socket clients)"
    elif [[ $ver -ge 180000 ]]; then
      v=$(runuser -u postgres -- psql -Atqc 'show ssl_groups')
      if [[ $v =~ $PQ_TLS_RE ]]; then ok "PostgreSQL: ssl_groups = $v"; else warn "PostgreSQL: ssl_groups = $v"; hint "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'"; fi
    else
      local la; la=$(runuser -u postgres -- psql -Atqc 'show listen_addresses')
      if [[ $la =~ ^(localhost|127\.0\.0\.1|::1|,| )*$ ]]; then info "PostgreSQL $((ver/10000)): TLS classical (ssl_ecdh_curve), but listen_addresses = $la: not exposed"
      else fail "PostgreSQL $((ver/10000)) with TLS on '$la': single ssl_ecdh_curve, no ML-KEM before PostgreSQL 18"; hint "upgrade to PostgreSQL 18+ and set ssl_groups"; fi
    fi
  fi
  [[ $any -eq 0 ]] && info "none of Apache, Postfix, Exim, Dovecot, HAProxy, OpenVPN, strongSwan, WireGuard, PostgreSQL found"
}

check_certs() {
  section "Certificates (signatures: inventory only)"
  [[ -x /usr/bin/python3 ]] || { info "certificate signatures unavailable (Python 3 required)"; return; }
  local detail
  while IFS= read -r detail; do info "$detail"; done < <(
    ACTION=certificate_details REMEDIATE="" JSON_FILE="" dependency_planner
  )
  hint "public key, issuer signature and handshake signature are separate; certificate replacement requires administrator review"
}

check_live() {
  section "Live TLS handshakes on listening ports"
  if [[ $OPENSSL_PQ -ne 1 ]]; then
    info "local openssl cannot offer ML-KEM: probe this host from a PQ-capable one:"
    hint "pqc-check.sh --no-local --probe $(hostname -I 2>/dev/null | awk '{print $1}'):PORT,... --probe-ssh $(hostname -I 2>/dev/null | awk '{print $1}')"
    return
  fi
  have ss || { info "ss not found"; return; }
  if have nginx && is_root; then
    SNI_CANDIDATES=$(nginx -T 2>/dev/null | sed -n 's/^[[:space:]]*server_name[[:space:]]\+\([^;]*\);.*/\1/p' |
      tr ' ' '\n' | grep -E '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' | awk '!s[$0]++' | head -n3 | paste -sd' ')
  fi
  local addr port scope tls=0 plain=""
  while read -r addr port scope; do
    [[ -z $port ]] && continue
    [[ ,$SKIP_PORTS, == *,$port,* ]] && continue
    local host=$addr; [[ $host == *:* ]] && host="[$host]"
    PROBE_LOOPBACK=0; [[ $scope == loopback ]] && PROBE_LOOPBACK=1
    if probe_tls "$host" "$port" "$addr:$port ($(ss -Hltnp "sport = :$port" 2>/dev/null | grep -o 'users:(("[^"]*' | head -n1 | cut -d'"' -f2))"; then tls=$((tls+1))
    else [[ " $plain " == *" $port "* ]] || plain+="$port "; fi
  done < <(listening_ports)
  PROBE_LOOPBACK=0
  [[ -n $plain ]] && info "not TLS (or no answer): ${plain% }"
  [[ $tls -eq 0 ]] && info "no TLS listener found"
  section "Live SSH key exchange"
  local p="" sshd; sshd=$(command -v sshd || echo /usr/sbin/sshd)
  is_root && p=$("$sshd" -T 2>/dev/null | awk 'tolower($1)=="port"{p=$2} END{print p}')
  p=${p:-22}
  if [[ -n $(ss -Hltn "sport = :$p" 2>/dev/null) ]]; then probe_ssh 127.0.0.1 "$p" "sshd 127.0.0.1:$p"
  else info "no SSH server listening on port $p"; fi
}

check_remote() {
  [[ -z $PROBE_TLS && -z $PROBE_SSH ]] && return
  section "Remote probes"
  if [[ -n $PROBE_TLS ]]; then
    if [[ $OPENSSL_PQ -ne 1 ]]; then fail "local openssl cannot offer ML-KEM, TLS probes skipped"
    else
      local t
      local hp sni
      for t in ${PROBE_TLS//,/ }; do
        hp=${t%%=*}; sni=""; [[ $t == *=* ]] && sni=${t#*=}
        probe_tls "${hp%:*}" "${hp##*:}" "$t" "$sni" || info "$t: not TLS or no answer"
      done
    fi
  fi
  if [[ -n $PROBE_SSH ]]; then
    local s
    for s in ${PROBE_SSH//,/ }; do
      if [[ $s == *:* ]]; then probe_ssh "${s%:*}" "${s##*:}" "ssh://$s"; else probe_ssh "$s" 22 "ssh://$s:22"; fi
    done
  fi
}

do_rollback() {
  is_root || die "--rollback needs root"
  local dir
  if [[ -n $ROLLBACK_ID ]]; then dir="$STATE_DIR/$ROLLBACK_ID"
  else   # newest run not rolled back yet
    local d; dir=""
    for d in "$STATE_DIR"/*/; do [[ -f $d/manifest && ! -e $d/rolled-back ]] && dir=${d%/}; done
  fi
  [[ -n $dir && -f $dir/manifest ]] || die "no run to roll back in $STATE_DIR"
  [[ -e $dir/rolled-back ]] && die "$dir was already rolled back"
  restore_files "$dir"
  local kind svc
  while IFS=$'\t' read -r kind svc; do
    [[ $kind == service ]] || continue
    case $svc in
      sshd) sshd -t && reload_service sshd && echo "sshd reloaded" ;;
      nginx) nginx -t 2>/dev/null && reload_service nginx && echo "nginx reloaded" ;;
    esac
  done <"$dir/manifest"
  date >"$dir/rolled-back"
  echo "rolled back $(basename "$dir"):"; grep -v '^service' "$dir/manifest" | sed 's/^/  /'
  exit 0
}

# Keep single-file deployment. Inventory needs Python; backend bindings are upgrade-only.
dependency_planner() {
  /usr/bin/python3 -I -B - "$0" "$ACTION" "$POLICY" "$JSON_FILE" "$QUIET" "$EXIT_ZERO" "$VERSION" "$REMEDIATE" <<'PYAPT'
import datetime
import email.utils
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time

script, action, policy, output, quiet, zero, version = sys.argv[1:8]
remediation_target = sys.argv[8] if len(sys.argv) > 8 else ""
os.environ.update(LC_ALL="C", PATH="/usr/sbin:/usr/bin:/sbin:/bin")
checks = []
report = dict(tool="pqc-check", version=version, os="linux", host=platform.node(),
              date=datetime.datetime.now(datetime.timezone.utc).isoformat(),
              policy=policy, mode="upgrade" if action == "audit" else "apply",
              checks=checks, backend="apt", package_status="not_attempted", migration_status="not_assessed")
SSH = "mlkem768x25519-sha256"
TLS = "SecP384r1MLKEM1024" if policy == "cnsa" else "X25519MLKEM768"
BASE = ("openssh-client", "openssh-server", "openssl")
LIB = re.compile(r"libssl[0-9][0-9.]*([a-z]+[0-9]*)?")
SERVICES = {"sshd", "nginx", "apache2", "haproxy", "dovecot", "postgres",
            "exim4", "master", "openvpn", "charon", "mysqld", "mariadbd",
            "httpd", "caddy", "sshd-session", "sshd-auth"}


def log(status, message):
    section = 'Applications' if action in ('applications', 'remediation_preview') else report["backend"].upper() + " dependencies"
    checks.append(dict(status=status, section=section, message=message))
    if quiet == "0" or status in ("WARN", "FAIL"):
        print(f"[{status}] {message}", flush=True)


def run(*args):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=15, stdin=subprocess.DEVNULL)
    return p.stdout.strip() if not p.returncode else None


def runtime(details=False):
    """Observe loaded objects, including stale mappings after a package change."""
    if details:
        return application_processes()
    mappings = set()
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            name = (proc / "comm").read_text().strip()
            if name not in SERVICES:
                continue
            mappings.add((name, "running"))
            for line in (proc / "maps").read_text().splitlines():
                if re.search(r"/lib(ssl|crypto)\.so", line):
                    mappings.add((name, line.split(None, 5)[5]))
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            mappings.add((name, "inaccessible"))
    return sorted(mappings)


def family(algorithms):
    tokens = set(re.split(r"[:,\s]+", algorithms or ""))
    if tokens.intersection({SSH, "mlkem768nistp256-sha256", TLS, "X25519MLKEM768", "SecP384r1MLKEM1024"}):
        return "hybrid_mlkem"
    if tokens.intersection({"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}):
        return "hybrid_sntrup"
    if any(t.startswith(("curve25519-", "ecdh-sha2-", "diffie-hellman-")) or t in
           {"X25519", "X448", "P-256", "P-384", "P-521"} for t in tokens):
        return "classical_only"
    return "unknown"


def ssh_directive(text, name):
    for line in (text or "").splitlines():
        fields = line.split(None, 1)
        if len(fields) == 2 and fields[0].lower() == name.lower():
            return fields[1].strip() or None
    return None


def kex_list(text):
    return ssh_directive(text, "kexalgorithms")


def capabilities(strict=True):
    client = run("ssh", "-Q", "kex") if Path("/usr/bin/ssh").exists() else None
    groups = run("openssl", "list", "-tls1_3", "-tls-groups") if Path("/usr/bin/openssl").exists() else None
    tls_support = TLS in re.split(r"[:\s]+", groups) if groups else None
    if tls_support is None and Path("/usr/bin/openssl").exists():
        # Older releases have no group listing. Parse only explicit rejection
        # during option processing, never a connection error or version number.
        probe = subprocess.run(["openssl", "s_client", "-groups", TLS, "-connect", "127.0.0.1:0"],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=5)
        if probe.returncode and f"group '{TLS}' cannot be set" in probe.stderr:
            tls_support = False
    server = effective = None
    if Path("/usr/sbin/sshd").exists() and os.geteuid() == 0:
        server = run("sshd", "-T", "-f", "/dev/null")
        effective = run("sshd", "-T")
        if effective is None:
            if strict:
                raise RuntimeError("sshd configuration or host keys unavailable")
            log("WARN", "sshd configuration or host keys unavailable; server capability unknown")
        if SSH in (kex_list(server) or "").split(",") and SSH not in (kex_list(effective) or "").split(","):
            log("WARN" if action == "audit" else "INFO", "sshd supports ML-KEM but configuration excludes it")
    offered = kex_list(server) if kex_list(effective) else None
    report["readiness"] = {
        "ssh_client": {"availability": family(client)},
        "ssh_server": {"availability": family(offered), "configuration": family(kex_list(effective))},
        "tls": {"availability": family(groups), "configuration": "unknown"},
        "negotiations": [],
    }
    return {"openssh-client": SSH in client.split() if client else None,
            "openssh-server": SSH in offered.split(",") if offered else None,
            "openssl": tls_support}


def release():
    fields = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines()
                  if "=" in line)
    return fields["ID"].strip('"'), fields["VERSION_CODENAME"].strip('"')


def authenticate(file, distro, codename):
    # Require an official signed InRelease and bind the exact local Packages
    # index to it, even when local APT configuration forces trusted=yes.
    sites = {"debian": {"deb.debian.org", "security.debian.org"},
             "ubuntu": {"archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com"}}
    # Exact regional aliases only. Never infer trust from a hostname suffix.
    sites["ubuntu"].update({"us.archive.ubuntu.com", "gb.archive.ubuntu.com",
                            "de.archive.ubuntu.com", "fr.archive.ubuntu.com"})
    index = Path(file.filename)
    prefix, tail = index.name.split("_dists_", 1)
    suite, relative = tail.split("_", 1)
    expected_origin = ("Debian Backports" if distro == "debian" and suite == codename + "-backports"
                       else distro.capitalize())
    if (file.site not in sites[distro] or not prefix.startswith(file.site + "_")
            or file.origin != expected_origin or file.component != "main"
            or suite not in {codename + suffix for suffix in ("", "-updates", "-security", "-backports")}):
        raise ValueError("unsupported origin or release")
    signed = index.with_name(prefix + "_dists_" + suite + "_InRelease")
    key = f"/usr/share/keyrings/{distro}-archive-keyring.gpg"
    if run("gpgv", "--keyring", key, str(signed)) is None:
        raise ValueError("unverified InRelease")
    data = signed.read_text()
    signed_code = re.search(r"^Codename: (.+)$", data, re.M)
    expected = suite if distro == "debian" else codename
    if not re.search(r"^Origin: " + re.escape(file.origin) + "$", data, re.M):
        raise ValueError("signed origin mismatch")
    if not signed_code or signed_code[1] != expected or (
            distro == "ubuntu" and f"Suite: {suite}\n" not in data):
        raise ValueError("signed release mismatch")
    expiry = re.search(r"^Valid-Until: (.+)$", data, re.M)
    if (not 0 <= time.time() - signed.stat().st_ctime <= 7 * 86400 or
            (expiry and email.utils.parsedate_to_datetime(expiry[1]).timestamp() <= time.time())):
        raise ValueError("stale index")
    if suite.endswith(("-security", "-updates", "-backports")):
        date = re.search(r"^Date: (.+)$", data, re.M)
        if not date or not 0 <= time.time() - email.utils.parsedate_to_datetime(date[1]).timestamp() <= 7 * 86400:
            raise ValueError("stale signed release")
    path = relative.split(".")[0].replace("_", "/")
    digest = hashlib.sha256()
    with subprocess.Popen(["/usr/lib/apt/apt-helper", "cat-file", str(index)],
                          stdout=subprocess.PIPE) as reader:
        for chunk in iter(lambda: reader.stdout.read(1048576), b""):
            digest.update(chunk)
    if reader.returncode or not re.search(r"^\s*" + digest.hexdigest() + r"\s+\d+\s+" +
                                          re.escape(path) + "$", data, re.M):
        raise ValueError("index checksum mismatch")


def validate(candidate):
    distro, code = release()
    if not candidate.downloadable or not candidate.record.get("SHA256"):
        raise ValueError("missing authenticated package hash")
    if not candidate.origins or not all(o.trusted for o in candidate.origins):
        raise ValueError("untrusted candidate")
    if not candidate._cand.file_list:
        raise ValueError("missing package index")
    for file, _ in candidate._cand.file_list:
        authenticate(file, distro, code)


# Reviewed records only. Keep this JSON literal on one line for the validator.
BUNDLED_JSON = r'[]'


def unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate evidence field")
    return dict(pairs)


def lab_results():
    """Local administrator attestations, never a replacement for APT authentication."""
    path = Path("/etc/pqc-check-candidates.json")
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return []
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise ValueError("unsafe candidate evidence ownership or permissions")
    records = json.loads(path.read_text(), object_pairs_hook=unique_fields)
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise ValueError("expected a list of candidate probe results")
    return records


def assess(pkg, records, cli_version=None, combination=None):
    distro, code = release()
    digest = pkg.candidate.record.get("SHA256", "")
    if not re.fullmatch("[0-9a-f]{64}", digest):
        return "unverified"
    key = dict(distro=distro, codename=code, package=pkg.fullname,
               version=pkg.candidate.version, sha256=digest,
               algorithm=SSH if pkg.name.startswith("openssh-") else TLS)
    if cli_version is not None:
        key["openssl_version"] = cli_version
    matches = []
    for record in records:
        if not all(record.get(k) == v for k, v in key.items()):
            continue
        if "transaction" in record:
            expiry = record.get("expires")
            if (type(expiry) is not int or expiry <= time.time()
                    or not isinstance(record.get("runtime"), dict)):
                return "unverified"
            if combination and (record["transaction"], record["runtime"]) != combination:
                continue
        elif any(k in record for k in ("runtime", "expires")):
            return "unverified"
        elif combination:
            # A legacy administrator assertion is scoped to one direct request.
            transaction, _ = combination
            others = {n: v["sha256"] for n, v in transaction.items() if n != pkg.fullname}
            if record.get("companions", {}) != others:
                continue
        matches.append(record.get("supported"))
    if not matches or any(type(v) is not bool or v != matches[0] for v in matches):
        return "unverified"
    return "confirmed" if matches[0] else "unsupported"


def linked_library():
    # A service mapping alone does not identify the provider used by the CLI probe.
    listing = run("ldd", "/usr/bin/openssl") or ""
    owners = {}
    for kind, path in re.findall(r"^\s*lib(ssl|crypto)\.so\S* => (/\S+)", listing, re.M):
        owner = run("dpkg-query", "-S", str(Path(path).resolve())) or ""
        if owner.count(": ") != 1 or "\n" in owner:
            return None
        owners[kind] = owner.split(": ")[0]
    if owners.get("crypto") == owners.get("ssl"):
        return owners.get("crypto")
    return None


# Embedded for standalone deployment. Source parity checked by offline tests.
SUPPORT = json.loads(r'{"schema":1,"reviewed":"2026-12-27","review_until":"2027-03-27","architectures":["amd64","arm64"],"components":["main"],"suites":["","-security","-updates","-backports"],"families":{"openssh":{"source":"openssh","binaries":["openssh-client","openssh-server","openssh-sftp-server"],"requires":["openssh-client","openssh-server","openssh-sftp-server"],"probe":"mlkem768x25519-sha256"},"openssl":{"source":"openssl","binaries":["openssl","libssl3","libssl3t64","openssl-provider-legacy"],"requires":["openssl"],"probe":"X25519MLKEM768"}},"vendors":{"debian":{"origin":"Debian","backports_origin":"Debian Backports","keyring":"/usr/share/keyrings/debian-archive-keyring.gpg","archive":"https://deb.debian.org/debian","security":"https://deb.debian.org/debian-security","releases":{"bookworm":{"version":"12","alias":"oldstable","standard_end":"2026-07-11","extended_end":"2028-06-30","backports_end":"2026-08-09","extended":"Debian LTS","packages":{"openssh":"limited_support","openssl":"limited_support"}},"trixie":{"version":"13","alias":"stable","standard_end":"2028-08-09","extended_end":"2030-06-30","extended":"Debian LTS","packages":{"openssh":"supported","openssl":"supported"}}}},"ubuntu":{"origin":"Ubuntu","backports_origin":"Ubuntu","keyring":"/usr/share/keyrings/ubuntu-archive-keyring.gpg","archive":"https://archive.ubuntu.com/ubuntu","security":"https://security.ubuntu.com/ubuntu","ports":{"arm64":"https://ports.ubuntu.com/ubuntu-ports"},"releases":{"jammy":{"version":"22.04","standard_end":"2027-04-30","extended":"Ubuntu Pro entitlement unverified","packages":{"openssh":"supported","openssl":"supported"}},"noble":{"version":"24.04","standard_end":"2029-04-30","extended":"Ubuntu Pro entitlement unverified","packages":{"openssh":"supported","openssl":"supported"}},"resolute":{"version":"26.04","standard_end":"2031-04-30","extended":"Ubuntu Pro entitlement unverified","packages":{"openssh":"supported","openssl":"supported"}}}}}}')


def assess_support(policy, vendor, code, arch, suite, component, source, binary, day):
    release = policy["vendors"].get(vendor, {}).get("releases", {}).get(code, {})
    distribution = "unknown"
    if release and day <= release["standard_end"]:
        distribution = "supported"
    elif release and day <= release.get("extended_end", ""):
        distribution = "limited_support"
    elif release and release.get("extended_end"):
        distribution = "end_of_life"
    suites = {code + suffix for suffix in policy["suites"]}
    channel = distribution if suite in suites and component in policy["components"] else "unknown"
    backport = suite == code + "-backports"
    if backport:
        channel = ("end_of_life" if day > release.get("backports_end", "9999-12-31")
                   else "limited_support")
    if suite in ("archive", "snapshot"):
        channel = "archived"
    architecture = "supported" if arch in policy["architectures"] else "unknown"
    package = release.get("packages", {}).get(source, "unknown")
    if binary not in policy["families"].get(source, {}).get("binaries", []) or backport:
        package = "unknown"
    package = release.get("exceptions", {}).get(binary, package)
    review = "supported" if policy["reviewed"] <= day <= policy["review_until"] else "unknown"
    layers = (distribution, channel, architecture, package, review)
    status = next((s for s in ("archived", "end_of_life", "unknown", "limited_support")
                   if s in layers), "supported")
    return dict(status=status, suite=suite, suite_support=channel, distribution=distribution,
                architecture=architecture, package=package, review=review,
                extended=release.get("extended", "unknown") if not backport else "ineligible",
                eligible=all(s == "supported" for s in layers))


def maintenance(pkg):
    distro, code = release()
    day = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    candidate = pkg.candidate
    result = []
    for index, _ in candidate._cand.file_list:
        # Use the same suite identifier as authenticate(), never the APT pin.
        suite = Path(index.filename).name.partition("_dists_")[2].partition("_")[0]
        result.append(assess_support(SUPPORT, distro, code, candidate.architecture, suite,
                                     index.component, candidate.source_name, pkg.name, day))
    return result


def plan(cache):
    caps = capabilities()
    mappings = runtime()
    blocked, targets, rows = [], [], {}
    names = list(BASE) + sorted(n for n in cache.keys() if LIB.fullmatch(n) and cache[n].is_installed)
    if "openssh-sftp-server" in cache and cache["openssh-sftp-server"].is_installed:
        names.append("openssh-sftp-server")
    for service, path in mappings:
        log("INFO", f"{service}: {path}")
        if path.endswith(" (deleted)") or path == "inaccessible":
            blocked.append(f"{service}: restart or inspect runtime libraries")
        elif path.startswith("/"):
            owner = run("dpkg-query", "-S", path)
            if not owner or owner.split(":")[0] not in names:
                blocked.append(f"{service}: unmanaged library {path}")
    missing = {name for name in BASE if name in cache and cache[name].is_installed
               and caps.get(name) is False}
    bundled = json.loads(BUNDLED_JSON, object_pairs_hook=unique_fields)
    if any("transaction" not in r for r in bundled):
        raise ValueError("bundled records require complete transaction evidence")
    records = bundled + lab_results()
    linked = linked_library() if "openssl" in missing and any(LIB.fullmatch(n) for n in names) else None
    covered = set()
    unknown = []
    companions = set()
    for name in names:
        pkg = cache[name] if name in cache else None
        installed = pkg.installed.version if pkg and pkg.is_installed else None
        cand = pkg.candidate if pkg else None
        available = cand.version if cand else None
        cap = caps.get("openssl" if LIB.fullmatch(name) else name)
        reason = "not installed"
        purpose = None
        assessment = None
        library = bool(LIB.fullmatch(name) and linked and pkg.fullname == linked)
        if installed:
            if pkg._pkg.selected_state == apt_pkg.SELSTATE_HOLD:
                reason = "held"
            elif not cand or not cand.downloadable:
                reason = "no repository candidate"
            elif apt_pkg.version_compare(available, installed) < 0:
                reason = "downgrade"
            elif any(apt_pkg.version_compare(v.version, available) > 0 and v.downloadable
                     and not all(o.archive.endswith("-backports") for o in v.origins)
                     for v in pkg.versions):
                reason = "newer version excluded by APT policy"
            elif installed == available:
                reason = "current"
            else:
                reason = "upgrade available"
                if name in missing or library:
                    cli = rows["openssl"]["installed"] if library else None
                    assessment = assess(pkg, records, cli)
                    purpose = {"confirmed": "pqc_required", "unsupported": "pqc_unsupported",
                               "unverified": "pqc_unverified"}[assessment]
                    if assessment == "confirmed" and not (library and "openssl" in covered):
                        targets.append(name)
                        covered.add("openssl" if library else name)
                    elif library and "openssl" in covered:
                        purpose = "library_alternative"
                    if library and assessment != "unsupported":
                        companions.add(name)
                elif LIB.fullmatch(name) and "openssl" in missing:
                    assessment, purpose = "unverified", "pqc_unverified"
                    companions.add(name)
                else:
                    purpose = "ordinary" if cap is not None or name not in BASE else "unknown"
                    if name.startswith("openssh-") and missing.intersection(BASE[:2]):
                        companions.add(name)
            if reason == "held":
                if name in missing:
                    blocked.append(name + ": held")
            elif reason not in ("current", "upgrade available"):
                blocked.append(name + ": " + reason)
        if installed and cap is None and (name in BASE or LIB.fullmatch(name)):
            unknown.append(name)
            log("WARN", name + ": ML-KEM capability unknown")
        lifecycle = maintenance(pkg) if reason == "upgrade available" else []
        if (name in missing or library) and reason == "upgrade available" and (
                not lifecycle or any(not m["eligible"] for m in lifecycle)):
            detail = ", ".join(m["suite"] + " " + m["status"] for m in lifecycle) or "unknown"
            blocked.append(name + ": security maintenance blocked (" + detail +
                           "). Keep vendor security updates and review a supported distribution upgrade.")
        rows[name] = dict(installed=installed, candidate=available, reason=reason, capability=cap,
                          maintenance=lifecycle,
                          upgrade_purpose=purpose, candidate_capability=assessment,
                          candidate_sha256=cand.record.get("SHA256") if assessment else None)
        log("WARN" if action == "audit" and installed and cap is False else "INFO",
            f"{name}: {installed} -> {available}, {reason}, ML-KEM={cap}, purpose={purpose}")
    if not any(rows[n]["installed"] for n in BASE):
        blocked.append("no installed capability probe")
    for name in unknown:
        if name == "openssh-server" and os.geteuid():
            blocked.append("insufficient privileges: rerun planning as root for sshd -T")
        else:
            blocked.append(name + ": unknown capability; check executable, providers and probe permissions")
    # A complete, separately approved SSH transaction can be independent of
    # a measured TLS limitation. No unknown, held or upgradable TLS component.
    ssh_only = (policy == "hybrid" and missing == set(BASE) and covered == set(BASE[:2])
                and linked is not None and all(row["reason"] == "current"
                    for n, row in rows.items() if n == "openssl" or LIB.fullmatch(n)))
    for name in sorted(missing.difference(covered)):
        if ssh_only and name == "openssl":
            continue
        candidates = [rows[name]]
        if name == "openssl":
            candidates.extend(row for n, row in rows.items() if LIB.fullmatch(n))
        states = {row["candidate_capability"] for row in candidates}
        if "unverified" in states:
            blocked.append(name + ": missing, stale or conflicting evidence; review exact lab results")
        elif "unsupported" in states:
            blocked.append(name + ": unsupported candidate; select a supported distribution build")
        else:
            blocked.append(name + ": unavailable upgrade; check holds, pins and distribution indexes")
    result = dict(scope="ssh_only" if ssh_only else "system", linked_library=linked, packages=rows, transaction=[], blocked=blocked, runtime=mappings)
    report["plan"] = result
    if cache.broken_count or cache.get_changes() or run("dpkg", "--audit") != "":
        blocked.append("incomplete dpkg state")
    if any(rows[name]["reason"] == "held" for name in missing):
        # Do not ask the resolver to break a hold to satisfy a sibling.
        return result
    requested = tuple(targets)
    for name in requested:
        cache[name].mark_upgrade()
    for pkg in sorted(cache.get_changes(), key=lambda p: p.fullname):
        old = pkg.installed.version if pkg.installed else None
        new = pkg.candidate.version if pkg.candidate and not pkg.marked_delete else None
        if pkg.name in companions and pkg.name not in targets:
            # Only the resolver may pull in an installed sibling.
            rows[pkg.name]["upgrade_purpose"] = "pqc_companion"
            targets.append(pkg.name)
        purpose = rows.get(pkg.name, {}).get("upgrade_purpose")
        change = dict(package=pkg.fullname, before=old, after=new, purpose=purpose)
        result["transaction"].append(change)
        log("INFO", f"simulate {pkg.fullname}: {old} -> {new} ({purpose})")
        if (pkg.name not in targets or not pkg.marked_upgrade or pkg.marked_delete
                or pkg._pkg.selected_state == apt_pkg.SELSTATE_HOLD
                or old != rows[pkg.name]["installed"] or new != rows[pkg.name]["candidate"]):
            blocked.append("unexpected change: " + pkg.fullname)
            continue
        try:
            validate(pkg.candidate)
            change["authenticated"] = True
            support = change["maintenance"] = maintenance(pkg)
            if not support or any(not m["eligible"] for m in support):
                blocked.append(pkg.name + ": destination security maintenance not established")
            change["sources"] = sorted((o.site, o.archive, o.component) for o in pkg.candidate.origins)
            change["sha256"] = pkg.candidate.record["SHA256"]
        except (ValueError, OSError, KeyError) as error:
            blocked.append(f"{pkg.name}: {error}")
    # Bind every direct request to the same complete resolver result.
    transaction = {c["package"]: dict(version=c["after"], sha256=c.get("sha256"))
                   for c in result["transaction"]}
    runtime_versions = {cache[n].fullname: row["installed"] for n, row in rows.items()
                        if row["installed"] and (LIB.fullmatch(n) or n == "openssl")}
    result["runtime_versions"] = runtime_versions
    starting = {c["package"]: c["before"] for c in result["transaction"]}
    for name in requested:
        cli = rows["openssl"]["installed"] if LIB.fullmatch(name) else None
        eligible = [r for r in records if "transaction" in r or len(requested) == 1]
        eligible = [r for r in eligible if r.get("scope", "system") == result["scope"]]
        eligible = [r for r in eligible if "observation" not in r
                    or r["observation"].get("before") == starting]
        if (any(not re.fullmatch("[0-9a-f]{64}", v["sha256"] or "") for v in transaction.values())
                or assess(cache[name], eligible, cli, (transaction, runtime_versions)) != "confirmed"):
            blocked.append(name + ": unverified candidate combination; test the full transaction and runtime")
    if cache.broken_count or len(result["transaction"]) != len(targets):
        blocked.append("incomplete simulation")
    return result


def confirm(packages):
    with open("/dev/tty", "w") as tty:
        warning = ("Packages may restart services. Rollback covers config only. "
                   if packages else "Configuration only. No packages will be installed. ")
        if report["plan"]["scope"] == "ssh_only":
            warning += "SSH ONLY. TLS remains unsupported. "
        tty.write(warning + "Type UPGRADE to proceed with remediation: ")
        tty.flush()
    with open("/dev/tty") as tty:
        return tty.readline().strip() == "UPGRADE"


class MigrationFailure(RuntimeError):
    """A completed transaction did not establish readiness."""


def record_versions(before, cache):
    after = report["after"] = {}
    for change in before["transaction"]:
        name = change["package"]
        pkg = cache[name] if name in cache else None
        after[name] = pkg.installed.version if pkg and pkg.installed else None
        log("INFO", f"{name}: {change['before']} -> installed {after[name]}")
    return after


def verify(before, cache):
    after = record_versions(before, cache)
    if any(after[c["package"]] != c["after"] for c in before["transaction"]):
        raise RuntimeError("installed versions differ from plan")
    if cache.broken_count or run("dpkg", "--audit") != "":
        raise RuntimeError("dpkg health check failed")
    if before["transaction"]:
        report["package_status"] = "installed"
        log("FIX", "APT installation and package versions verified")
    report["migration_status"] = "unverified"
    current = runtime()
    for service, path in before["runtime"]:
        if (service, "running") not in current:
            raise MigrationFailure(service + " stopped")
    for service, path in current:
        if path.endswith(" (deleted)") or path == "inaccessible":
            raise MigrationFailure(service + " requires restart or inspection")
        if path.startswith("/"):
            owner = run("dpkg-query", "-S", path)
            if not owner or owner.split(":")[0] not in before["packages"]:
                raise MigrationFailure(service + " loaded an unmanaged library")
    if ("nginx", "running") in current and run("nginx", "-t") is None:
        raise MigrationFailure("nginx health check failed")
    report["readiness_before"] = report.get("readiness")
    caps = report["capabilities_after"] = capabilities()
    for name in BASE:
        if name == "openssl" and before["scope"] == "ssh_only" and caps[name] is False:
            continue
        if before["packages"][name]["installed"] and not caps[name]:
            raise MigrationFailure(name + " ML-KEM capability missing or unknown")
    if Path("/run/reboot-required").exists():
        log("WARN", "system reports reboot required")


def configure():
    # Delegate backups, syntax validation, reloads and local handshake checks
    # to the original script, with no upgrade flag or remote targets.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "audit.json"
        args = ["bash", script, "--apply", "--policy", policy, "--json", str(path)]
        if quiet == "1":
            args.append("--quiet")
        rc = subprocess.call(args)
        if rc not in (0, 1, 2):
            raise RuntimeError("configuration audit failed")
        audit = json.loads(path.read_text())
        if audit.get("summary", {}).get("fixes"):
            # The first audit records pre-repair configuration findings.
            # Retain them separately and measure the resulting live policy.
            report["repair_checks"] = audit["checks"]
            fixes = [c for c in audit["checks"] if c["status"] == "FIX"]
            args.remove("--apply")
            rc = subprocess.call(args)
            if rc not in (0, 1, 2):
                raise RuntimeError("post-repair audit failed")
            checks.extend(fixes)
            audit = json.loads(path.read_text())
        checks.extend(audit["checks"])
        observed = audit.get("negotiations", [])
        report.setdefault("readiness", {})["negotiations"] = observed
        if "ssh_server" in report["readiness"] and report["plan"]["packages"]["openssh-server"]["installed"]:
            effective = run("sshd", "-T") or ""
            report["readiness"]["ssh_server"]["configuration"] = family(kex_list(effective))
        if "ssh_client" in report["readiness"] and report["plan"]["packages"]["openssh-client"]["installed"]:
            client = kex_list(run("ssh", "-G", "pqc-check.invalid"))
            report["readiness"]["ssh_client"]["configured_first"] = family((client or "").split(",")[0])
        if "tls" in report["readiness"] and ("nginx", "running") in report["plan"]["runtime"]:
            dump = run("nginx", "-T") or ""
            directives = re.findall(r"^\s*ssl_ecdh_curve\s+([^;\s]+)\s*;", dump, re.M)
            # Keep individual overrides distinct across virtual hosts.
            report["readiness"]["tls"]["nginx_overrides"] = [
                family(value.replace("/", ":").replace("?", "")) for value in directives]
        report["readiness"]["configuration_checks"] = [
            c for c in audit["checks"] if c["section"] in ("OpenSSH server", "OpenSSH client", "nginx")]
        if report["plan"]["packages"]["openssh-server"]["installed"]:
            if not any(c["protocol"] == "ssh" and c["algorithm"] == SSH for c in observed):
                rc = max(rc, 1)
                log("WARN", "Fresh local SSH ML-KEM negotiation not verified")
        if not any(c["protocol"] == "tls" and c["algorithm"] == TLS
                   and c["enforcement"] in ("hybrid_preferred", "classical_rejected") for c in observed):
            if report["plan"]["packages"]["openssl"]["installed"]:
                log("WARN", "No confirmed local TLS hybrid handshake")
                rc = max(rc, 1)
        return rc


def workflow():
    if action == "apply" and os.geteuid():
        raise RuntimeError("insufficient privileges: --upgrade --apply requires root")
    first = plan(apt.Cache(memonly=True))
    if first["blocked"]:
        if any("security maintenance" in reason for reason in first["blocked"]):
            report["remediation"] = "blocked_security_lifecycle"
        report["package_status"] = "blocked"
        log("INFO", "Resolve blockers and rerun --upgrade --dry-run before applying")
        for reason in first["blocked"]:
            log("FAIL", "blocked: " + reason)
        return 2
    packages = bool(first["transaction"])
    if first["scope"] == "ssh_only":
        log("WARN", "SSH packages only. TLS remains blocked. No configuration changes. "
            "Review distribution TLS support separately.")
    if packages:
        log("WARN" if action == "audit" else "INFO", "Upgrades may restart services. "
            "Configuration rollback cannot undo packages.")
    else:
        report["package_status"] = "not_needed"
        log("INFO", "No PQC dependency changes")
    if action != "apply":
        return int(packages or any(c["status"] == "WARN" for c in checks))
    if quiet == "1" or not confirm(packages):
        raise RuntimeError("transaction not confirmed")
    with apt_pkg.SystemLock(), apt_pkg.FileLock("/var/lib/apt/lists/lock"):
        cache = apt.Cache(memonly=True)
        if plan(cache) != first:
            report["confirmed_plan"] = first
            raise RuntimeError("plan changed after confirmation")
        if packages:
            os.environ["DEBIAN_FRONTEND"] = "noninteractive"
            report["package_status"] = "failed"
            try:
                if not cache.commit(allow_unauthenticated=False):
                    raise RuntimeError("install failed")
            except Exception:
                record_versions(first, apt.Cache(memonly=True))
                raise
            report["package_status"] = "unverified"
            cache = apt.Cache(memonly=True)
        verify(first, cache)
    if first["scope"] == "ssh_only":
        report["migration_status"] = "partial"
        report["migration"] = {"ssh": "capability_installed", "tls": "unsupported"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ssh.json"
            port = ssh_directive(run("sshd", "-T"), "port") or "22"
            rc = subprocess.call(["bash", script, "--no-local", "--probe-ssh", "127.0.0.1:" + port,
                                  "--json", str(path), "--quiet"])
            if rc in (0, 1, 2) and path.exists():
                observed = json.loads(path.read_text()).get("negotiations", [])
                report["readiness"]["negotiations"] = observed
                if any(c["protocol"] == "ssh" and c["algorithm"] == SSH for c in observed):
                    report["migration"]["ssh"] = "mlkem_negotiated"
        log("FAIL", "Partial migration: SSH " + report["migration"]["ssh"] +
            ". TLS unsupported. Verify a fresh administrative session.")
        return 2
    rc = configure()
    if any(c["status"] == "WARN" for c in checks):
        rc = max(rc, 1)
    report["migration_status"] = ("verified", "unverified", "failed")[rc]
    return rc


# DNF planning deliberately never invokes a transaction or a dependency solver.
RPM_BASE = ("openssh", "openssh-clients", "openssh-server", "openssl", "openssl-libs",
            "nginx", "crypto-policies")
RPM_FORMAT = "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\\n"


def detect_backend():
    import shutil
    fields = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines()
                  if "=" in line and not line.startswith("#"))
    distro = fields.get("ID", "").strip('"').strip("'")
    report["distribution"] = dict(id=distro, version_id=fields.get("VERSION_ID", "").strip('"').strip("'"))
    if distro in ("debian", "ubuntu"):
        return "apt", None
    ancestry = fields.get("ID_LIKE", "").strip('"').strip("'").split()
    if distro == "arch" or "arch" in ancestry:
        if not all(shutil.which(tool) for tool in ("pacman", "pacman-conf", "vercmp")):
            raise RuntimeError("Arch planning requires pacman, pacman-conf and vercmp")
        dbpath = run("pacman-conf", "DBPath")
        if not dbpath or not (Path(dbpath) / "local").is_dir() or run("pacman", "-Qq", "pacman") != "pacman":
            raise RuntimeError("Arch installed package database unavailable")
        return "pacman", "pacman"
    if distro not in ("fedora", "rhel", "rocky", "almalinux", "centos"):
        raise RuntimeError("no supported dependency backend for " + distro)
    for command in ("dnf5", "dnf", "dnf4"):
        executable = shutil.which(command)
        if not executable:
            continue
        # DNF4 --version initializes a system hawkey.log before parsing --setopt.
        # Query the owning RPM instead, resolving aliases to the actual executable.
        owner = (run("rpm", "-qf", "--queryformat", "%{NAME}\t%{VERSION}",
                     str(Path(executable).resolve())) or "").split("\t")
        if len(owner) != 2 or owner[0] not in ("dnf", "dnf4", "dnf5", "python3-dnf"):
            continue
        major = owner[1].split(".")[0]
        if major in ("4", "5"):
            report["backend_version"] = owner[1]
            return "dnf" + major, command
    raise RuntimeError("RPM planning requires an identifiable DNF4 or DNF5")


def rpm_rows(text):
    rows = []
    for line in (text or "").splitlines():
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 6:
            raise RuntimeError("unsupported RPM/DNF query output")
        name, epoch, ver, rel, arch, origin = parts
        if epoch in ("(none)", ""):
            epoch = "0"
        if not epoch.isdigit() or not all((name, ver, rel, arch)):
            raise RuntimeError("invalid RPM package identity")
        rows.append(dict(name=name, epoch=epoch, version=ver, release=rel,
                         architecture=arch, origin=origin if origin != "(none)" else None,
                         evr=f"{epoch}:{ver}-{rel}"))
    return rows


def rpm_compare(left, right):
    # Distro bindings use librpm's epoch/version/release ordering, including ~ and ^.
    import rpm
    return rpm.labelCompare(tuple(left[k] for k in ("epoch", "version", "release")),
                            tuple(right[k] for k in ("epoch", "version", "release")))


def dnf_constraints():
    paths = [Path("/etc/dnf/dnf.conf"), *Path("/etc/yum.repos.d").glob("*.repo"),
             *Path("/etc/dnf/libdnf5.conf.d").glob("*.conf"),
             Path("/etc/dnf/plugins/versionlock.conf"),
             Path("/etc/dnf/plugins/versionlock.list"), Path("/etc/dnf/versionlock.toml")]
    observations = []
    for path in paths:
        try:
            lines = path.read_text().splitlines()
        except FileNotFoundError:
            continue
        except OSError:
            observations.append(dict(path=str(path), status="inaccessible"))
            continue
        relevant = [line.strip() for line in lines if line.strip() and
                    not line.lstrip().startswith(("#", ";")) and
                    ("versionlock" in str(path) or re.match(
                        r"\s*(?:exclude|excludepkgs|includepkgs|enabled|metadata_expire|cachedir|reposdir)\s*=", line))]
        if relevant:
            observations.append(dict(path=str(path), lines=relevant))
    return dict(observations=observations, status="partial",
                versionlocks_applied=False,
                limitation="Repoquery is not a solver; versionlocks, custom plugin paths and policy may further restrict candidates")


def dnf_metadata(backend):
    roots = [Path("/var/cache/dnf" if backend == "dnf4" else "/var/cache/libdnf5")]
    if backend == "dnf5":
        roots.append(Path.home() / ".cache/libdnf5")
    observations = []
    for root in roots:
        try:
            for path in root.glob("*/repodata/repomd.xml"):
                age = max(0, int(time.time() - path.stat().st_mtime))
                observations.append(dict(path=str(path), age_seconds=age,
                                         possibly_stale=age > 172800))
        except OSError:
            continue
    return dict(cache_only=True, status="freshness_unknown" if observations else "missing_or_inaccessible",
                observations=observations,
                limitation="Cache-only accepts expired metadata. Age over 48 hours is a hint, not configured expiry; custom cache paths and repository coverage are unknown")


def dnf_optional_run(*args):
    try:
        return run(*args)
    except (OSError, subprocess.TimeoutExpired):
        return None


def dnf_crypto_policy():
    paths = ("/etc/crypto-policies/config", "/etc/crypto-policies/state/current",
             "/proc/sys/crypto/fips_enabled", "/etc/system-fips",
             "/etc/crypto-policies/back-ends/openssh.config",
             "/etc/crypto-policies/back-ends/opensshserver.config",
             "/etc/crypto-policies/back-ends/opensslcnf.config")
    observed = {}
    for name in paths:
        try:
            observed[name] = Path(name).read_text().strip()
        except FileNotFoundError:
            observed[name] = None
        except OSError:
            observed[name] = "inaccessible"
    fips = observed["/proc/sys/crypto/fips_enabled"]
    mode = observed["/etc/crypto-policies/state/current"] or observed["/etc/crypto-policies/config"]
    restrictions = []
    if fips == "1" or observed["/etc/system-fips"] is not None or "FIPS" in (mode or "").upper():
        restrictions.append("FIPS mode or policy may restrict hybrid key exchange; effects are distribution specific")
    effective = dnf_optional_run("ssh", "-G", "-F", "/etc/ssh/ssh_config", "localhost")
    client = kex_list(effective)
    if client and SSH not in client.split(","):
        restrictions.append("System SSH client configuration does not offer ML-KEM for localhost")
    server = dnf_optional_run("sshd", "-T")
    daemon = kex_list(server)
    if daemon and SSH not in daemon.split(","):
        restrictions.append("Effective sshd configuration does not offer ML-KEM")
    config = Path(os.environ.get("OPENSSL_CONF", "/etc/pki/tls/openssl.cnf"))
    try:
        observed[str(config)] = "\n".join(line for line in config.read_text().splitlines()
            if re.match(r"\s*(?:\[|\.include|openssl_conf|ssl_conf|providers|Groups|CipherString|MinProtocol|activate|default_properties|fips)", line, re.I))
    except OSError:
        observed[str(config)] = "unavailable"
    openssl_env = {key: os.environ[key] for key in ("OPENSSL_CONF", "OPENSSL_MODULES") if key in os.environ}
    return dict(observed=observed, fips_enabled=True if fips == "1" else False if fips == "0" else None,
                effective_policy=mode, ssh_client_kex=client, ssh_server_kex=daemon,
                openssl_environment=openssl_env, restrictions=restrictions, effects="unknown",
                limitation="OpenSSL probes use active configuration; include chains, service overrides and per-host SSH policies are not fully evaluated")


def dnf_query(command, backend, scratch, names):
    # Plugins are disabled to prevent refresh hooks or subscription-manager writes.
    # This also means plugin restrictions are observations, not solver guarantees.
    plugin = "--disable-plugin=*" if backend == "dnf5" else "--disableplugin=*"
    repo_tag = "repoid" if backend == "dnf5" else "reponame"
    args = [command, "--quiet", "--cacheonly", "--assumeno", plugin,
            "--setopt=logdir=" + scratch, "--setopt=persistdir=" + scratch,
            "--setopt=*.build_cache=False", "--setopt=skip_if_unavailable=False",
            "repoquery", "--available", "--queryformat",
            "%{name}\t%{epoch}\t%{version}\t%{release}\t%{arch}\t%{" + repo_tag + "}\\n", *names]
    p = subprocess.run(args, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
    if p.returncode:
        raise RuntimeError("cached repoquery unavailable: " + (p.stderr.strip() or p.stdout.strip())[-1200:])
    # DNF4 emits a newline per row; DNF5 requires one in the format.
    return rpm_rows(p.stdout)


def dnf_plan(backend, command):
    log("INFO", "Backend: " + backend + " " + report.get("backend_version", "") + "; cache-only RPM planning")
    if action == "apply":
        log("FAIL", "Automatic DNF transactions are not supported in this release; no package or configuration changes attempted")
        return 3
    limitations = ["Read-only inventory and candidate comparison; transaction simulation unavailable",
                  "Dependency additions, removals, obsoletes, module streams and installability are not resolved",
                  "Candidates are unverified; package versions cannot prove PQC capability or distribution backports",
                  "Plugins are disabled; subscription-managed repositories and versionlocks may not be represented",
                  "Metadata freshness and enabled repository coverage cannot be guaranteed"]
    plan = dict(packages={}, transaction=[], blocked=[], limitations=limitations,
                transaction_simulation="unavailable", metadata=dnf_metadata(backend),
                constraints=dnf_constraints(), runtime=runtime(), crypto_policy=dnf_crypto_policy())
    report["plan"] = plan
    for item in limitations:
        log("WARN", item)
    crypto = plan["crypto_policy"]
    log("INFO", "System crypto policy: " + str(crypto.get("effective_policy") or "unknown") +
        "; FIPS indicator: " + str(crypto.get("fips_enabled")))
    for item in crypto["restrictions"]:
        log("WARN", item)
    listing = run("rpm", "-qa", "--queryformat", RPM_FORMAT)
    if listing is None:
        raise RuntimeError("RPM inventory unavailable")
    installed = [row for row in rpm_rows(listing) if row["name"] in RPM_BASE]
    for name in RPM_BASE:
        if not any(row["name"] == name for row in installed):
            plan["packages"][name] = dict(installed=None, candidate=None, reason="not installed")
    # Reuse the existing measured capabilities, with RPM package names mapped here.
    try:
        probes = capabilities(strict=False)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        probes = {}
        log("WARN", "Capability unknown: " + str(error))
    probe_names = {"openssh-clients": "openssh-client", "openssh-server": "openssh-server",
                   "openssl": "openssl", "openssl-libs": "openssl"}
    candidates = []
    try:
        with tempfile.TemporaryDirectory(prefix="pqc-dnf-") as scratch:
            candidates = dnf_query(command, backend, scratch, list(RPM_BASE))
        if not candidates:
            plan["blocked"].append("No candidates in visible local metadata; repositories may be missing, disabled or excluded")
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        plan["blocked"].append(str(error))
    for row in installed:
        row["origin_kind"] = "rpm_vendor; installed repository unknown"
        key = row["name"] + ":" + row["architecture"]
        matching = [c for c in candidates if c["name"] == row["name"] and c["architecture"] == row["architecture"]]
        best = []
        try:
            for candidate in matching:
                comparison = rpm_compare(candidate, best[0] if best else row)
                if comparison > 0:
                    best = [candidate]
                elif comparison == 0 and best:
                    best.append(candidate)
        except ImportError:
            plan["blocked"].append("Native RPM version comparison requires distro python3-rpm")
            best = []
        capability = probes.get(probe_names.get(row["name"]))
        candidate = best[0] if best else None
        purpose = ("ordinary" if capability is True else "pqc_unverified" if capability is False else "unknown")
        plan["packages"][key] = dict(installed=row, candidate=candidate,
            candidate_repositories=sorted({c["origin"] for c in best}),
            candidate_capability="unverified" if candidate else None,
            capability=capability, upgrade_purpose=purpose if candidate else None,
            eligible=False, reason="upgrade available; installability unknown" if candidate else "no newer visible candidate")
        log("WARN" if candidate else "INFO", key + " " + row["evr"] +
            (" -> " + candidate["evr"] + " (unverified; repositories: " +
             ", ".join(sorted({c["origin"] for c in best})) + ")" if candidate else "; no newer visible candidate"))
    libraries = []
    linked = dnf_optional_run("ldd", "/usr/bin/openssl") or ""
    mappings = list(plan["runtime"]) + [("openssl", path) for path in re.findall(
        r"lib(?:ssl|crypto)\.so\S* => (/\S+)", linked)]
    for service, path in mappings:
        if path.startswith("/"):
            owner = run("rpm", "-qf", "--queryformat", RPM_FORMAT, path.removesuffix(" (deleted)"))
            libraries.append(dict(service=service, path=path, owners=rpm_rows(owner)))
    plan["runtime_libraries"] = libraries
    for reason in plan["blocked"]:
        log("FAIL", reason)
    return 2 if plan["blocked"] else 1


# Pacman queries use existing databases only; never request a transaction.
PACMAN_BASE = ("openssh", "openssl", "openssl-1.1", "nginx", "apache", "haproxy",
               "caddy", "gnutls", "libssh", "libssh2", "curl")


def pacman_config(key):
    value = run("pacman-conf", key)
    if value is None:
        raise RuntimeError("pacman configuration unavailable: " + key)
    return value.splitlines()


def pacman_info(text):
    """Read stable C-locale field labels, excluding descriptions and personal data."""
    fields = {}
    for line in (text or "").splitlines():
        if line and not line[0].isspace() and ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
    if not text:
        return None
    if not all(fields.get(key) for key in ("Name", "Version", "Architecture")):
        raise RuntimeError("unsupported pacman package information")
    return dict(name=fields["Name"], version=fields["Version"],
                architecture=fields["Architecture"], repository=fields.get("Repository"),
                groups=[] if fields.get("Groups", "None") == "None" else fields["Groups"].split())


def pacman_compare(left, right):
    result = run("vercmp", left, right)
    if result not in ("-1", "0", "1"):
        raise RuntimeError("native Arch version comparison unavailable (requires vercmp)")
    return int(result)


def pacman_metadata(dbpath, repositories):
    observations = []
    for repo in repositories:
        path = Path(dbpath) / "sync" / (repo + ".db")
        try:
            age = max(0, int(time.time() - path.stat().st_mtime))
            # Verify readability, without parsing or modifying the database.
            with path.open("rb") as stream:
                if not stream.read(1):
                    raise OSError("empty database")
            observations.append(dict(repository=repo, age_seconds=age, possibly_stale=age > 172800))
        except OSError:
            observations.append(dict(repository=repo, status="missing_or_inaccessible"))
    return dict(cache_only=True, observations=observations,
                status="missing_or_inaccessible" if not repositories or any(
                    "status" in row for row in observations) else "freshness_unknown",
                limitation="Local database age over 48 hours is a hint only; freshness and installability are unknown")


def pacman_plan():
    log("INFO", "Backend: pacman; read-only Arch dependency planning")
    report["read_only"] = True
    distribution = report.get("distribution", {})
    log("INFO", "Distribution: " + distribution.get("id", "unknown") + " " + distribution.get("version_id", ""))
    if action == "apply":
        log("FAIL", "Automatic pacman transactions are unsupported; no package or configuration changes attempted")
        return 3
    import fnmatch
    repositories = pacman_config("--repo-list")
    dbpath = pacman_config("DBPath")[0]
    architectures = pacman_config("Architecture")
    constraints = dict(ignore_pkg=pacman_config("IgnorePkg"), ignore_group=pacman_config("IgnoreGroup"),
                       repository_priority=repositories, repository_usage={})
    for repo in repositories:
        usage = run("pacman-conf", "--repo", repo, "Usage")
        constraints["repository_usage"][repo] = usage.split() if usage else []
    limitations = ["Read-only local metadata; no refresh, downloads, dependency resolution or installation",
                  "Candidates are unverified and may be stale or uninstallable; versions do not prove PQC capability",
                  "Arch partial upgrades are unsupported: use your normal full-system upgrade procedure and rerun the audit",
                  "Installed package availability does not establish running service behavior; process visibility may be incomplete",
                  "Installed repository provenance is unknown; foreign packages are not assumed to originate from the AUR"]
    plan = dict(packages={}, transaction=[], blocked=[], limitations=limitations,
                transaction_simulation="unavailable", metadata=pacman_metadata(dbpath, repositories),
                constraints=constraints, runtime=runtime())
    report["plan"] = plan
    for item in limitations:
        log("WARN", item)
    if plan["metadata"]["status"] == "missing_or_inaccessible":
        plan["blocked"].append("Configured sync metadata missing or inaccessible; repository priority coverage incomplete")
    if any(row.get("possibly_stale") for row in plan["metadata"]["observations"]):
        log("WARN", "Some local sync databases are older than 48 hours; candidate freshness unknown")
    try:
        probes = capabilities(strict=False)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        probes = {}
        log("WARN", "Capability unknown: " + str(error))
    for component, value in probes.items():
        log("INFO", component + " measured ML-KEM capability: " + str(value))
    # Runtime library owners extend only the relevant inventory, not the whole system.
    linked = dnf_optional_run("ldd", "/usr/bin/openssl") or ""
    mappings = list(plan["runtime"]) + [("openssl", path) for path in re.findall(
        r"lib(?:ssl|crypto)\.so\S* => (/\S+)", linked)]
    names = set(PACMAN_BASE)
    libraries = []
    for service, path in mappings:
        if path.startswith("/"):
            owners = (run("pacman", "-Qqo", "--", path.removesuffix(" (deleted)")) or "").splitlines()
            names.update(owners)
            libraries.append(dict(service=service, path=path, owners=owners))
            log("INFO", service + " runtime library " + path + "; owners: " + (", ".join(owners) or "unknown"))
    plan["runtime_libraries"] = libraries
    for name in sorted(names):
        installed = pacman_info(run("pacman", "-Qi", "--", name))
        if not installed:
            plan["packages"][name] = dict(installed=None, candidate=None, reason="not installed")
            log("INFO", name + "; not installed")
            continue
        # -Qm is relative to the visible sync databases, never an origin assertion.
        foreign = run("pacman", "-Qmq", "--", name)
        installed.update(origin_kind="unknown", foreign_to_visible_sync=bool(foreign))
        candidates = []
        for repo in repositories:
            candidate = pacman_info(run("pacman", "-Si", "--", repo + "/" + name))
            if candidate:
                candidates.append(candidate)
        # Priority wins regardless of version. Never fall through to a lower repo
        # just because the first package has a different architecture or Usage.
        candidate = candidates[0] if candidates else None
        ignored = ["IgnorePkg:" + pattern for pattern in constraints["ignore_pkg"]
                   if fnmatch.fnmatchcase(name, pattern)]
        ignored += ["IgnoreGroup:" + pattern for pattern in constraints["ignore_group"]
                    if any(fnmatch.fnmatchcase(group, pattern) for group in installed["groups"] +
                           (candidate["groups"] if candidate else []))]
        comparison = None
        if candidate:
            comparison = pacman_compare(candidate["version"], installed["version"])
        capability = probes.get("openssl") if name == "openssl" else None
        measured = None
        if name == "openssh":
            measured = dict(client=probes.get("openssh-client"), server=probes.get("openssh-server"))
            capability = (True if all(v is True for v in measured.values()) else
                          False if any(v is False for v in measured.values()) else None)
        restrictions = list(ignored)
        if candidate:
            if candidate["architecture"] not in [*architectures, "any"]:
                restrictions.append("candidate architecture not configured")
            usage = constraints["repository_usage"][candidate["repository"]]
            if not set(usage).intersection({"All", "Upgrade"}):
                restrictions.append("repository not enabled for upgrades or Usage unknown")
        reason = ("candidate unavailable in visible sync databases" if not candidate else
                  "upgrade available; installability unknown" if comparison > 0 else
                  "installed newer than repository candidate" if comparison < 0 else "current in local metadata")
        row = dict(installed=installed, candidate=candidate, repository_available=bool(candidate),
                   candidate_repositories=[c["repository"] for c in candidates],
                   candidate_capability="unverified" if candidate else None,
                   comparison=comparison, upgrade_available=comparison == 1,
                   capability=capability, measured_capabilities=measured,
                   upgrade_purpose=("ordinary" if capability is True else "pqc_unverified" if capability is False
                                    else "unknown") if comparison == 1 else None,
                   ignored=bool(ignored), restrictions=restrictions, eligible=False, reason=reason)
        plan["packages"][name] = row
        log("INFO", name + ":" + installed["architecture"] + " " + installed["version"] +
            ("; candidate " + candidate["version"] + " (" + candidate["repository"] + ")" if candidate else "") +
            "; " + reason)
        for restriction in restrictions:
            log("WARN", name + ": " + restriction)
    for reason in plan["blocked"]:
        log("FAIL", reason)
    return 2 if plan["blocked"] else 1


# Application inventory shares the standalone planner's report writer and helpers.
# Never execute /proc/PID/exe, ldd, configuration hooks, or PATH-selected programs.
APPLICATIONS = {
    'ssh_client': ('OpenSSH client', ('ssh',), ('ssh',), ('-V',)),
    'ssh_server': ('OpenSSH server', ('sshd',), ('sshd', 'sshd-session', 'sshd-auth'), ('-V',)),
    'nginx': ('nginx', ('nginx',), ('nginx',), ('-V',)),
    'apache': ('Apache', ('apache2', 'httpd'), ('apache2', 'httpd'), ('-v',)),
    'haproxy': ('HAProxy', ('haproxy',), ('haproxy',), ('-vv',)),
    'caddy': ('Caddy', ('caddy',), ('caddy',), ('version',)),
    'curl': ('curl', ('curl',), ('curl',), ('--version',)),
    'postfix': ('Postfix', ('postconf',), ('master',), ('-h', 'mail_version')),
    'dovecot': ('Dovecot', ('dovecot',), ('dovecot',), ('--version',)),
    'postgresql': ('PostgreSQL', ('postgres',), ('postgres', 'postmaster'), ('--version',)),
    'exim': ('Exim', ('exim4', 'exim'), ('exim4', 'exim'), ('-bV',)),
}
CRYPTO_MAP = re.compile(r'/(?:lib(?:ssl|crypto|gnutls|boringssl|aws[-_]lc|rustls)[^/]*\.so[^/]*|mod_ssl\.so)(?: \(deleted\))?$')


def trusted_file(path):
    """Only root-owned, non-writable system files with equally safe parents."""
    try:
        path = Path(path).resolve(strict=True)
        if not path.is_file() or not str(path).startswith(('/usr/', '/bin/', '/sbin/', '/lib/', '/lib64/')):
            return None
        for part in (path, *path.parents):
            info = part.stat()
            if info.st_uid != 0 or info.st_mode & 0o022:
                return None
        return str(path)
    except OSError:
        return None


def application_binary(names, trusted=True):
    roots = ['/usr/sbin', '/usr/bin', '/sbin', '/bin', '/usr/lib/postfix/bin', '/usr/lib/postfix/sbin']
    roots += [str(p) for p in sorted(Path('/usr/lib/postgresql').glob('*/bin'))]
    for name in names:
        for root in roots:
            location = Path(root) / name
            candidate = trusted_file(location) if trusted else str(location) if location.is_file() else None
            if candidate and os.access(candidate, os.X_OK):
                return candidate
    return None


def app_command(executable, *args):
    if not executable:
        return None, 'missing_dependency'
    try:
        result = subprocess.run([executable, *args], capture_output=True, text=True,
                                stdin=subprocess.DEVNULL, timeout=5,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/nonexistent'})
        text = result.stdout + '\n' + result.stderr
        if result.returncode == 0:
            return text.strip(), None
        # Return categories only: diagnostics may contain sensitive configuration.
        reason = ('host_keys_unavailable' if re.search(r'no hostkeys|no host keys', text, re.I) else
                  'permission_denied' if re.search(r'permission denied|operation not permitted', text, re.I) else
                  'configuration_or_command_unavailable')
        return None, reason
    except subprocess.TimeoutExpired:
        return None, 'timeout'
    except (OSError, UnicodeError):
        return None, 'command_unavailable'


def application_sshd_config(path, *args):
    text, reason = app_command(path, '-T', *args)
    if reason in ('host_keys_unavailable', 'permission_denied'):
        fallback, _ = app_command(path, '-G', *args)
        if kex_list(fallback):
            # -G prints configuration without -T's host-key validation.
            return fallback, reason, 'sshd -G'
    return text, reason, 'sshd -T' if text is not None else None


def application_owner(path):
    if not path:
        return None
    # Query installed databases only. Do not initialize package planners or caches.
    for tool, args in (('pacman', ('-Qqo', '--', path)),
                       ('dpkg-query', ('-S', path)),
                       ('rpm', ('-qf', '--queryformat', '%{NAME}', path))):
        binary = application_binary((tool,))
        if binary:
            text, _ = app_command(binary, *args)
            if text:
                return sorted(set(line.split(': ')[0] for line in text.splitlines()))
    return None


def implementation(text):
    # Specific alternatives first: compatibility strings may also mention OpenSSL.
    for pattern, name in ((r'BoringSSL', 'BoringSSL'), (r'AWS[-_]LC', 'AWS-LC'),
                          (r'LibreSSL', 'LibreSSL'), (r'GnuTLS', 'GnuTLS'),
                          (r'rustls', 'Rustls'), (r'OpenSSL', 'OpenSSL')):
        if re.search(pattern, text or '', re.I):
            return name
    return 'unknown'


def application_processes():
    """Inspect comm first; only relevant processes get executable/map inspection."""
    rows, incomplete = [], False
    names = {name for spec in APPLICATIONS.values() for name in spec[2]}
    try:
        procs = list(Path('/proc').glob('[0-9]*'))
    except OSError:
        return [], True
    for proc in procs:
        try:
            name = (proc / 'comm').read_text().strip()
        except FileNotFoundError:
            continue
        except OSError:
            incomplete = True
            continue
        if name not in names:
            continue
        row = dict(pid=int(proc.name), name=name, executable=None, libraries=[], visibility='complete')
        try:
            row['executable'] = os.readlink(proc / 'exe')
        except FileNotFoundError:
            continue
        except OSError:
            row['visibility'] = 'partial'
        if name == 'master' and '/postfix/' not in (row['executable'] or ''):
            continue
        try:
            for line in (proc / 'maps').read_text().splitlines():
                fields = line.split(None, 5)
                if len(fields) == 6 and CRYPTO_MAP.search(fields[5]):
                    path = fields[5]
                    item = dict(path=path, implementation=implementation(path), stale=path.endswith(' (deleted)'))
                    if item not in row['libraries']:
                        row['libraries'].append(item)
        except FileNotFoundError:
            continue
        except OSError:
            row['visibility'] = 'partial'
        rows.append(row)
    # hidepid may hide other users entirely; absence then cannot establish stopped.
    try:
        if re.search(r'\bhidepid=(?!0(?:,|\s))', Path('/proc/mounts').read_text()):
            incomplete = True
    except OSError:
        incomplete = True
    return rows, incomplete


CONFIG_PATHS = {
    'ssh_client': ('/etc/ssh/ssh_config', '/etc/ssh/ssh_config.d/*.conf'),
    'ssh_server': ('/etc/ssh/sshd_config', '/etc/ssh/sshd_config.d/*.conf'),
    'nginx': ('/etc/nginx/nginx.conf', '/etc/nginx/conf.d/*.conf', '/etc/nginx/sites-enabled/*'),
    'apache': ('/etc/apache2/apache2.conf', '/etc/apache2/mods-enabled/*.conf',
               '/etc/apache2/sites-enabled/*', '/etc/apache2/conf-enabled/*.conf',
               '/etc/httpd/conf/httpd.conf', '/etc/httpd/conf.d/*.conf', '/etc/httpd/conf/extra/*.conf'),
    'haproxy': ('/etc/haproxy/haproxy.cfg', '/etc/haproxy/conf.d/*.cfg'),
    'postfix': ('/etc/postfix/main.cf',),
    'dovecot': ('/etc/dovecot/dovecot.conf', '/etc/dovecot/conf.d/*.conf'),
}


def group_restriction(value):
    """A literal classical-only allowlist is a restriction; expressions stay unknown."""
    tokens = re.split(r'[:,/\s]+', value.strip('"\'; '))
    if not tokens or any(not t or t.startswith(('+', '-', '^', '@', '$', '?', '*')) for t in tokens):
        return False
    classical = re.compile(r'(?:X25519|X448|prime256v1|secp\d+r1|P-\d+|ffdhe\d+|'
                           r'curve25519-sha256(?:@libssh.org)?|ecdh-sha2-nistp\d+|diffie-hellman-[\w@.-]+)', re.I)
    return all(classical.fullmatch(t) for t in tokens)


def application_config(key):
    import glob
    observations, inaccessible = [], False
    for pattern in CONFIG_PATHS.get(key, ()):
        paths = glob.glob(pattern) if '*' in pattern else [pattern]
        for filename in paths[:128]:
            try:
                path = Path(filename)
                if not path.is_file():
                    continue
                if path.stat().st_size > 1024 * 1024:
                    inaccessible = True
                    continue
                text = path.read_text()
            except (OSError, UnicodeError):
                inaccessible = True
                continue
            for line in text.splitlines():
                line = line.split('#', 1)[0].strip()
                # Extract only algorithm values, never complete lines or includes.
                patterns = {
                    'ssh_client': r'^KexAlgorithms\s+(\S+)',
                    'ssh_server': r'^KexAlgorithms\s+(\S+)',
                    'nginx': r'^(?:ssl_ecdh_curve|(?:proxy_)?ssl_conf_command\s+(?:Groups|Curves))\s+([^;]+)',
                    'apache': r'^SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(.+)',
                    'haproxy': r'^(ssl-default-(?:bind|server)-curves)\s+(.+)',
                    'postfix': r'^tls_eecdh_auto_curves\s*=\s*(.+)',
                    'dovecot': r'^ssl_curve_list\s*=\s*(.+)',
                }
                match = re.match(patterns[key], line, re.I)
                scope = 'unspecified'
                if key == 'haproxy':
                    if match:
                        scope = 'frontend' if 'bind' in match[1] else 'backend'
                        value = match[2]
                    else:
                        match = re.match(r'^(bind|server|default-server)\s+.*?\bcurves\s+(\S+)', line, re.I)
                        if not match:
                            continue
                        scope = 'frontend' if match[1].lower() == 'bind' else 'backend'
                        value = match[2]
                elif match:
                    value = match[1]
                    if key == 'nginx':
                        scope = 'backend' if line.startswith('proxy_') else 'frontend'
                else:
                    continue
                if group_restriction(value):
                    observations.append(dict(scope=scope, finding='explicit_classical_group_allowlist'))
    return dict(status='configuration_restricted' if observations else 'unknown',
                effective='unknown', coverage='partial', inaccessible=inaccessible,
                restrictions=observations)


def application_version(key, text):
    # Select only known version tokens; verbose output may contain build paths.
    pattern = {
        'ssh_client': r'OpenSSH_[\w.+-]+', 'ssh_server': r'OpenSSH_[\w.+-]+',
        'nginx': r'nginx/[\w.+-]+', 'apache': r'Apache/[\w.+-]+',
        'haproxy': r'HAProxy version\s+([\w.+~-]+)', 'caddy': r'\bv\d+[\w.+-]*',
        'curl': r'curl [\w.+-]+', 'postfix': r'^\d+[\w.+-]*',
        'dovecot': r'^\d+[\w.+-]*', 'postgresql': r'PostgreSQL\)\s+([\w.+-]+)',
        'exim': r'Exim version\s+([\w.+-]+)',
    }[key]
    match = re.search(pattern, text or '')
    return (match[1] if match.lastindex else match[0]) if match else None


# Exact identifiers verified by native OpenSSH queries, OpenSSL documentation,
# and RFC 10073. Unrecognized names are retained without a security assertion.
COMPOSITE_SIGNATURES = {
    'id-MLDSA44-Ed25519-SHA512': 39,
    'id-MLDSA44-ECDSA-P256-SHA256': 40,
    'id-MLDSA65-ECDSA-P256-SHA512': 45,
    'id-MLDSA65-ECDSA-P384-SHA512': 46,
    'id-MLDSA65-Ed25519-SHA512': 48,
    'id-MLDSA87-Ed448-SHAKE256': 51,
}


def signature_family(algorithm):
    value = (algorithm or '').lower()
    if value in ('ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519-cert'):
        return 'hybrid_mldsa_ed25519'
    for name, oid in COMPOSITE_SIGNATURES.items():
        if value in (name.lower(), '1.3.6.1.5.5.7.6.' + str(oid)):
            return 'hybrid_mldsa_ed25519' if 'ed25519' in name.lower() else 'hybrid_signature'
    if value in {alias for size in (44, 65, 87) for alias in (f'ml-dsa-{size}', f'mldsa{size}', f'id-ml-dsa-{size}')} or value in (
            '2.16.840.1.101.3.4.3.17', '2.16.840.1.101.3.4.3.18', '2.16.840.1.101.3.4.3.19'):
        return 'post_quantum_mldsa'
    if re.fullmatch(r'(?:ssh-rsa|rsa-sha2-(?:256|512))(?:-cert-v01@openssh.com)?', value) or value in (
            'rsaencryption', 'rsassa-pss', 'rsa-pss', 'rsa') or re.fullmatch(r'sha(?:1|224|256|384|512)withrsaencryption', value):
        return 'classical_rsa'
    ecdsa = {f'ecdsa-sha2-nistp{size}{suffix}' for size in (256, 384, 521)
             for suffix in ('', '-cert-v01@openssh.com')}
    ecdsa.update(prefix + 'ecdsa-sha2-nistp256' + suffix
                 for prefix in ('sk-', 'webauthn-sk-')
                 for suffix in ('@openssh.com', '-cert-v01@openssh.com'))
    if value in ecdsa or value in ('idecpublickey', 'ecdsa') or re.fullmatch(r'ecdsa-with-sha(?:1|224|256|384|512)', value):
        return 'classical_ecdsa'
    if value in ('ssh-ed25519', 'ssh-ed25519-cert-v01@openssh.com', 'ed25519',
                 'sk-ssh-ed25519@openssh.com', 'sk-ssh-ed25519-cert-v01@openssh.com'):
        return 'classical_ed25519'
    if value == 'ed448':
        return 'classical_ed448'
    return 'unknown'


def signature_algorithms(text):
    # Queries and effective directives contain algorithm identifiers only.
    return [dict(algorithm=a, family=signature_family(a))
            for a in re.split(r'[,\s]+', (text or '').strip()) if a]


def public_host_keys(directory=Path('/etc/ssh')):
    rows, inaccessible = [], False
    try:
        paths = sorted(directory.glob('ssh_host_*_key.pub'))
        for path in paths:
            try:
                # Never infer a private filename or call ssh-keygen on one.
                if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
                    inaccessible = True
                    continue
                with path.open() as public:
                    fields = public.readline(65536).split()
                if len(fields) < 2 or fields[0].startswith('-----'):
                    inaccessible = True
                    continue
                # Drop encoded key bytes, comments and fingerprints.
                rows.append(dict(algorithm=fields[0], family=signature_family(fields[0])))
            except (OSError, UnicodeError):
                inaccessible = True
    except OSError:
        inaccessible = True
    return dict(status='observed' if rows else 'unavailable', keys=rows, inaccessible=inaccessible,
                coverage='standard public host key filenames only; configured use unverified')


def client_signature_config():
    import glob
    values, inaccessible = [], False
    for pattern in CONFIG_PATHS['ssh_client']:
        for filename in (glob.glob(pattern) if '*' in pattern else [pattern])[:128]:
            try:
                path = Path(filename)
                if not path.is_file():
                    continue
                if path.stat().st_size > 1024 * 1024:
                    inaccessible = True
                    continue
                for line in path.read_text().splitlines():
                    fields = line.split('#', 1)[0].split()
                    if len(fields) == 2 and fields[0].lower() in (
                            'hostkeyalgorithms', 'pubkeyacceptedalgorithms', 'kexalgorithms'):
                        values.append(fields[0] + ' ' + fields[1])
            except (OSError, UnicodeError):
                inaccessible = True
    return '\n'.join(values), 'permission_or_coverage_incomplete' if inaccessible else None


def ssh_authentication(key, path, effective=None, source=None):
    ssh = path if key == 'ssh_client' else application_binary(('ssh',))
    supported, reason = app_command(ssh, '-Q', 'HostKeyAlgorithms') if ssh else (None, 'missing_dependency')
    signatures, signature_reason = app_command(ssh, '-Q', 'sig') if ssh else (None, 'missing_dependency')
    if key == 'ssh_client':
        effective, config_reason = client_signature_config()
        source = 'system directives; partial; Host/Match/Include/user precedence unevaluated'
    else:
        config_reason = None
    # Keep modifier expressions raw; they are not selected or expanded algorithms.
    configured = ssh_directive(effective, 'hostkeyalgorithms')
    accepted = ssh_directive(effective, 'pubkeyacceptedalgorithms')
    return dict(supported_host_algorithms=signature_algorithms(supported),
                supported_signature_algorithms=signature_algorithms(signatures),
                capability_source='ssh executable; server capability unverified' if key == 'ssh_server' else 'ssh -Q',
                capability_status=reason or signature_reason or 'observed',
                configured_host_algorithms=signature_algorithms(configured),
                accepted_user_signature_algorithms=signature_algorithms(accepted),
                configuration_source=source, configuration_status=config_reason or ('observed' if configured or accepted else 'unavailable'),
                public_host_keys=public_host_keys() if key == 'ssh_server' else None,
                observed_host_signature=dict(status='not_tested', algorithm='unknown', family='unknown'),
                successful_user_authentication=dict(status='not_tested', algorithm='unknown', family='unknown'))


def certificate_metadata(text):
    def field(pattern):
        match = re.search(pattern, text or '', re.M)
        return match[1].strip() if match else 'unknown'
    public = field(r'^\s*Public Key Algorithm:\s*(.+)')
    issuer = field(r'^\s*Signature Algorithm:\s*(.+)')
    parameters = re.findall(r'^\s*(?:Public-Key:|ASN1 OID:|NIST CURVE:)\s*(.+)', text or '', re.M)
    return dict(public_key=dict(algorithm=public, family=signature_family(public)),
                issuer_signature=dict(algorithm=issuer, family=signature_family(issuer)),
                parameters=[v.strip() for v in parameters],
                not_after=field(r'^\s*Not After\s*:\s*(.+)'),
                handshake_signature=dict(status='not_tested', algorithm='unknown'))


def application_certificates(key):
    import glob
    rows, inaccessible = [], False
    if key not in ('nginx', 'apache'):
        return dict(status='unavailable', certificates=[], coverage='not inspected')
    openssl = application_binary(('openssl',))
    seen = set()
    for pattern in CONFIG_PATHS[key]:
        for filename in (glob.glob(pattern) if '*' in pattern else [pattern])[:128]:
            try:
                config = Path(filename)
                if not config.is_file():
                    continue
                if config.stat().st_size > 1024 * 1024:
                    inaccessible = True
                    continue
                lines = config.read_text().splitlines()
            except (OSError, UnicodeError):
                inaccessible = True
                continue
            for line in lines:
                match = re.match(r'^\s*(?:ssl_certificate\s+|SSLCertificateFile\s+)([^;#]+)', line, re.I)
                if not match:
                    continue
                cert = match[1].strip().strip('"\'')
                # No variable expansion, relative paths, private-key directives or hooks.
                if not cert.startswith('/') or any(c in cert for c in '$*\n') or cert in seen:
                    inaccessible = True
                    continue
                seen.add(cert)
                text, reason = app_command(openssl, 'x509', '-in', cert, '-noout', '-text')
                if reason:
                    inaccessible = True
                    continue
                rows.append(certificate_metadata(text))
    return dict(status='observed' if rows else 'unavailable', certificates=rows,
                inaccessible=inaccessible, coverage='leaf certificates in supported config paths; includes partial')


def remediation_preview(target):
    key = {'ssh-client': 'ssh_client', 'ssh-server': 'ssh_server', 'nginx': 'nginx'}[target]
    report.update(mode='remediation_preview', backend='applications', read_only=True, negotiations=[], authentication_observations=[])
    path = application_binary(APPLICATIONS[key][1])
    current, changes, blockers = {}, [], ['Targeted apply is unavailable; preview only']
    if not path:
        blockers.append('Trusted application executable unavailable')
    elif key.startswith('ssh_'):
        if key == 'ssh_server':
            text, reason, source = application_sshd_config(path)
        else:
            text, reason = client_signature_config()
            source = 'system directives; partial; precedence unevaluated'
        allowed = (kex_list(text) or '').split(',') if kex_list(text) else []
        current = dict(KexAlgorithms=allowed, source=source)
        supported, error = app_command(application_binary(('ssh',)), '-Q', 'kex')
        # Reorder only algorithms already allowed; never add to an administrator allowlist.
        choices = [a for a in allowed if a in (supported or '').splitlines() and a.startswith(('mlkem', 'sntrup'))]
        want = choices + [a for a in allowed if a not in choices]
        if choices and want != allowed and not allowed[0].startswith(('mlkem', 'sntrup')):
            changes.append(dict(directive='KexAlgorithms', current=','.join(allowed), proposed=','.join(want),
                                reason='Prefer an already allowed supported hybrid; retain the complete allowlist'))
        if not choices:
            blockers.append('No supported hybrid in the effective allowlist; administrator review required')
        if reason or error or not allowed:
            blockers.append('Effective configuration or capability unavailable; no safe change established')
        blockers.append('Host/Match/Include contexts and instance overrides require review')
        if key == 'ssh_client':
            blockers.append('Client directives are partial, not an effective per-destination policy')
    else:
        config = application_config(key)
        current = dict(group_restrictions=config, relevant_directives=nginx_group_directives())
        blockers.append('nginx contexts, linked TLS capabilities and effective precedence require review')
        if config.get('restrictions'):
            blockers.append('Explicit group allowlist preserved; adding algorithms requires administrator review')
        # Do not invent a deployable group list from a version string.
    preview = dict(target=target, current=current, proposed_changes=changes,
                   reason='Prefer supported hybrid key exchange without changing authentication policies',
                   affected_service='sshd' if key == 'ssh_server' else 'nginx' if key == 'nginx' else 'ssh client',
                   activation='reload after validation' if key != 'ssh_client' else 'new client invocations',
                   rollback='No changes or backups made. Existing global --apply uses configuration backups and --rollback RUN_ID; packages and keys are not restored',
                   blocked=blockers, apply_supported=False)
    report['remediation'] = preview
    if quiet == '0':
        print(json.dumps(preview, indent=2))
    log('WARN', target + ': read-only remediation preview; targeted apply unavailable')
    return 1


def nginx_group_directives():
    # Read only the same supported files as inventory. Output crypto directives only.
    import glob
    rows = []
    for pattern in CONFIG_PATHS['nginx']:
        for filename in (glob.glob(pattern) if '*' in pattern else [pattern])[:128]:
            try:
                path = Path(filename)
                if not path.is_file() or path.stat().st_size > 1024 * 1024:
                    continue
                for line in path.read_text().splitlines():
                    match = re.match(r'^\s*(ssl_ecdh_curve|(?:proxy_)?ssl_conf_command\s+(?:Groups|Curves))\s+([A-Za-z0-9_:/?*+.-]+)\s*;', line)
                    if match:
                        rows.append(dict(directive=match[1], value=match[2]))
            except (OSError, UnicodeError):
                continue
    return rows


def application_inventory():
    report.update(mode='applications', read_only=True, backend='applications', negotiations=[], authentication_observations=[])
    processes, hidden = runtime(details=True)
    rows = []
    for key, (label, binaries, names, flags) in APPLICATIONS.items():
        path = application_binary(binaries)
        location = path or application_binary(binaries, trusted=False)
        instances = [dict(p) for p in processes if p['name'] in names]
        row = dict(id=key, name=label, installed=True if location else ('unknown' if instances else False),
                   executable=location, owning_packages=application_owner(location), version=None,
                   running='running' if instances else 'unknown' if hidden else 'not_running',
                   instances=instances, build_crypto=dict(implementation='unknown', version=None),
                   reported_runtime_crypto=dict(implementation='unknown', version=None),
                   version_output_crypto=dict(implementation='unknown', version=None),
                   runtime_crypto=[], library_capability='unknown', application_capability='unknown',
                   configuration=dict(status='unknown', effective='unknown', coverage='partial'),
                   observed_negotiation='unknown', negotiation_status='not_tested', authentication_security='unknown',
                   recommendations=[], limitations=[])
        rows.append(row)
        if not location and not instances:
            row['application_capability'] = 'not_installed'
            row['limitations'].append('No executable found in supported system locations; custom installs are unverified')
            continue
        text, error = app_command(path, *flags)
        row['version'] = application_version(key, text)
        if error:
            row['limitations'].append('Version query: ' + error)
        row['version_output_crypto']['implementation'] = implementation(text)
        # Explicitly separate nginx/HAProxy build and reported runtime versions.
        for marker, field in (('built with', 'build_crypto'), ('running with', 'reported_runtime_crypto'),
                              ('Built with', 'build_crypto'), ('Running on', 'reported_runtime_crypto')):
            match = re.search(re.escape(marker) + r'\s+(?:(?:OpenSSL|LibreSSL|BoringSSL|AWS[-_]LC)\s+version\s*:\s*)?(OpenSSL|LibreSSL|BoringSSL|AWS[-_]LC)\s+([0-9][\w.+-]*)', text or '')
            if match:
                row[field] = dict(implementation=implementation(match[1]), version=match[2])
        for instance in instances:
            for lib in instance['libraries']:
                lib = dict(lib, owning_packages=application_owner(lib['path'].removesuffix(' (deleted)')))
                if lib['implementation'] == 'unknown' and not lib['stale']:
                    owners = lib['owning_packages'] or []
                    branded = implementation(' '.join(owners))
                    if branded != 'unknown':
                        lib['implementation'] = branded
                    elif any(re.fullmatch(r'libssl(?:1\.1|3|3t64)(?::[\w-]+)?', owner) for owner in owners):
                        lib['implementation'] = 'OpenSSL'
                if lib not in row['runtime_crypto']:
                    row['runtime_crypto'].append(lib)
        if key == 'caddy':
            go, _ = app_command(application_binary(('go',)), 'version', '-m', path) if path else (None, None)
            match = re.search(r':\s+(go\d+[\w.+-]*)', go or '')
            row['go_build_version'] = match[1] if match else None
            row['build_crypto'] = dict(implementation='Go crypto/tls', version=None)
            row['limitations'].append('Standard Caddy TLS stack; custom modules and negotiated groups unverified')
            row['recommendations'].append('Review the independently bundled Go TLS stack; system OpenSSL updates may have no effect')
        if key == 'curl':
            # curl --version describes its own TLS backend, not a listening service.
            row['reported_runtime_crypto']['implementation'] = implementation(text)
            match = re.search(r'(OpenSSL|LibreSSL|GnuTLS|rustls)/([\w.+-]+)', text or '', re.I)
            if match:
                row['reported_runtime_crypto']['version'] = match[2]
            row['build_crypto'] = dict(implementation='unknown', version=None)
            row['limitations'].append('Client TLS backend only; supported groups and service behavior unverified')
        row['configuration'] = application_config(key)
        if not key.startswith('ssh_'):
            row['certificates'] = application_certificates(key)
            row['handshake_signature'] = dict(status='not_tested', algorithm='unknown')
        if key in ('ssh_client', 'ssh_server'):
            row['supported_kex_algorithms'] = []
            row['supported_kex_status'] = 'unavailable'
            row['authentication_note'] = 'Hybrid key exchange does not establish post-quantum authentication or signature security'
            if key == 'ssh_client':
                supported, reason = app_command(path, '-Q', 'kex')
                row['application_capability'] = family(supported)
                row['supported_kex_algorithms'] = (supported or '').splitlines()
                row['supported_kex_status'] = reason or 'observed'
                row['authentication'] = ssh_authentication(key, path)
                row['limitations'].append('Client configuration is partial; user/Host/Match/Include and preferences are not evaluated')
            else:
                baseline, reason, baseline_source = application_sshd_config(path, '-f', '/dev/null')
                effective, effective_reason, source = application_sshd_config(path)
                effective_kex = kex_list(effective)
                row['authentication'] = ssh_authentication(key, path, effective, source)
                row['configuration'].update(default_offer=family(kex_list(baseline)),
                                            default_algorithms=kex_list(baseline),
                                            default_source=baseline_source, algorithms=effective_kex,
                                            source=source, host_key_validation='passed' if source == 'sshd -T' else 'unknown')
                row['configuration']['effective'] = family(effective_kex)
                if effective_kex and group_restriction(effective_kex):
                    row['configuration']['status'] = 'configuration_restricted'
                row['limitations'].append('Server configuration offers do not establish executable capability or negotiation; Match contexts and custom instance configs unverified')
                if effective_reason:
                    row['limitations'].append('Server -T validation: ' + effective_reason)
                    if source is None and effective_reason in ('permission_denied', 'host_keys_unavailable'):
                        row['recommendations'].append('Repeat the server audit with permissions to read its configuration and host keys')
            if reason:
                row['limitations'].append(('Default server configuration query: ' if key == 'ssh_server' else 'Supported key exchange query: ') + reason)
        if row['configuration']['status'] == 'configuration_restricted':
            row['recommendations'].append('Review SSH key exchange preferences' if key.startswith('ssh_') else 'Review TLS group restrictions in the indicated scopes')
        if any(lib['stale'] for lib in row['runtime_crypto']):
            row['recommendations'].append('Plan a service restart for deleted cryptographic library mappings after reviewing availability requirements')
        if any(p['visibility'] != 'complete' for p in instances) or row['configuration'].get('inaccessible') or hidden:
            row['recommendations'].append('Repeat the audit with sufficient permissions for configuration and runtime mappings')
        if key == 'apache':
            row['mod_ssl'] = 'loaded' if any('/mod_ssl.so' in lib['path'] for lib in row['runtime_crypto']) else 'unknown'
        row['recommendation_actions'] = []
        if row['configuration']['status'] == 'configuration_restricted':
            directive = {'apache': 'SSLOpenSSLConfCmd Groups/Curves',
                         'haproxy': 'frontend/backend curves', 'postfix': 'tls_eecdh_auto_curves',
                         'dovecot': 'ssl_curve_list', 'nginx': 'ssl_ecdh_curve/ssl_conf_command'}.get(key, 'KexAlgorithms')
            row['recommendation_actions'].append(dict(kind='configuration_review', directive=directive,
                reason='Explicit classical group allowlist observed; retain administrator restrictions until approved'))
        backend = row['reported_runtime_crypto']['implementation']
        if backend == 'unknown':
            backend = row['version_output_crypto']['implementation']
        if key == 'caddy':
            backend = 'Go crypto/tls'
        if backend not in ('unknown', 'OpenSSL'):
            row['recommendation_actions'].append(dict(kind='application_or_backend_upgrade_review',
                implementation=backend, reason='Independent TLS implementation; system OpenSSL upgrades do not establish capability'))
        if key not in ('ssh_client', 'ssh_server'):
            row['recommendation_actions'].append(dict(kind='capability_verification',
                reason='Verify application/backend group support before configuration or package changes; no library substitution proposed'))
            row['recommendations'].append('Verify TLS negotiation using a compatible client and an endpoint with established ownership')
        else:
            row['recommendations'].append('Verify SSH negotiation using a compatible peer; hybrid exchange does not protect authentication signatures')
        row['limitations'].append('Library presence and package versions do not establish application hybrid capability')
    report['applications'] = rows
    detected = [row for row in rows if row['installed'] is not False or row['instances']]
    summary = dict(detected=len(detected), observed_hybrid=0,
                   configuration_restricted=sum(row['configuration']['status'] == 'configuration_restricted' for row in detected),
                   further_verification=len(detected))
    report['application_summary'] = summary
    if quiet == '0':
        print(f"{'Application':<18} {'TLS/SSH stack':<19} {'Capability':<22} {'Configuration':<24} Negotiated")
        for row in detected:
            stack = ','.join(sorted({lib['implementation'] for lib in row['runtime_crypto'] if lib['implementation'] != 'unknown'})) or row['reported_runtime_crypto']['implementation']
            if stack == 'unknown':
                stack = row['build_crypto']['implementation']
            if stack == 'unknown':
                stack = row['version_output_crypto']['implementation']
            state = row['application_capability']
            config = row['configuration']['status']
            if config == 'unknown':
                config = row['configuration']['effective']
            print(f"{row['name']:<18} {stack:<19} {state:<22} {config:<24} not tested")
            if 'authentication' in row:
                auth = row['authentication']
                families = sorted({a['family'] for a in auth['configured_host_algorithms']})
                print('  Configured host signatures: ' + (', '.join(families) or 'unavailable') +
                      '; successful user authentication: not tested')
            for cert in row.get('certificates', {}).get('certificates', []):
                print('  Certificate public key: ' + cert['public_key']['algorithm'] +
                      '; issuer signature: ' + cert['issuer_signature']['algorithm'])
        print('Applications: {detected}; observed hybrid: {observed_hybrid}; configuration restrictions: '
              '{configuration_restricted}; further verification: {further_verification}'.format(**summary))
    log('WARN' if detected else 'INFO', 'Passive application inventory: negotiation and authentication require separate verification')
    return 1 if detected else 0


def main():
    global apt, apt_pkg
    if action == 'authentication_details':
        key = remediation_target.replace('-', '_')
        path = application_binary(APPLICATIONS[key][1])
        effective, source = None, None
        if key == 'ssh_server' and path:
            effective, _, source = application_sshd_config(path)
        auth = ssh_authentication(key, path, effective, source)
        for field, value in auth.items():
            print(field + ': ' + json.dumps(value, separators=(',', ':')))
        return 0
    if action == 'certificate_details':
        for key in ('nginx', 'apache'):
            print(key + ': ' + json.dumps(application_certificates(key), separators=(',', ':')))
        return 0
    if action == 'certificate_text':
        # storeutl uses numbered certificate blocks; x509 output is a single block.
        blocks = re.split(r'^\d+: Certificate.*$', Path(remediation_target).read_text(), flags=re.M)
        for block in blocks:
            if 'Public Key Algorithm:' in block:
                print(json.dumps(certificate_metadata(block), separators=(',', ':')))
        return 0
    try:
        backend, command = (None, None) if action in ("applications", "remediation_preview") else detect_backend()
        report["backend"] = backend
        if action == "applications":
            rc = application_inventory()
        elif action == "remediation_preview":
            rc = remediation_preview(remediation_target)
        elif backend == "apt":
            import apt
            import apt_pkg
            apt_pkg.config.set("Dir::Cache::srcpkgcache", "")
            if release()[0] not in ("debian", "ubuntu"):
                raise RuntimeError("only Debian and Ubuntu APT are supported")
            rc = workflow()
        elif backend == "pacman":
            rc = pacman_plan()
        else:
            rc = dnf_plan(backend, command)
    except MigrationFailure as error:
        report["migration_status"] = "failed"
        log("FAIL", f"Migration failed: {error}")
        rc = 2
    except Exception as error:
        hint = " (requires distro python3-apt)" if isinstance(error, ImportError) else ""
        log("FAIL", f"{str(report['backend'] or 'applications').upper()} blocked: {error}{hint}")
        rc = 3
    counts = {key: sum(c["status"] == status for c in checks)
              for key, status in zip(("ok", "warnings", "failures", "fixes"),
                                     ("OK", "WARN", "FAIL", "FIX"))}
    rc = max(rc, 2 if counts["failures"] else 1 if counts["warnings"] else 0)
    report.update(summary=counts, exit_code=rc)
    if output:
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=Path(output).parent, delete=False) as tmp:
                json.dump(report, tmp, indent=2)
                tmp.write("\n")
            os.replace(tmp.name, output)
        except OSError as error:
            print(error, file=sys.stderr)
            return 3
    return 0 if zero == "1" and rc < 3 else rc


if __name__ == "__main__":
    sys.exit(main())
PYAPT
}

# ------------------------------------------------------------------ main ---

while [[ $# -gt 0 ]]; do
  case $1 in
    --remediate|--apply|--rollback|--upgrade|--dry-run|--policy|--probe|--probe-ssh|--no-local|--skip-ports|--timeout)
      APPLICATION_CONFLICT=1 ;;
  esac
  case $1 in
    --remediate|--json|--policy|--probe|--probe-ssh|--skip-ports|--timeout)
      [[ -n ${2:-} && $2 != --* ]] || die "$1 requires a value" ;;
  esac
  case $1 in
    --rollback|--upgrade|--policy|--probe|--probe-ssh|--no-local|--skip-ports|--timeout) REMEDIATION_CONFLICT=1 ;;
  esac
  case $1 in
    --remediate) [[ -z $REMEDIATE ]] || die "select one remediation target"; REMEDIATE=$2; shift ;;
    --upgrade) UPGRADE=1 ;;
    --applications) APPLICATIONS=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --apply) [[ $ACTION != rollback ]] || die "conflicting actions"; ACTION=apply ;;
    --rollback) [[ $ACTION != apply ]] || die "conflicting actions"; ACTION=rollback; [[ ${2:-} =~ ^[0-9]{8}-[0-9]{6}$ ]] && { ROLLBACK_ID=$2; shift; } ;;
    --policy) POLICY=${2:-}; shift; [[ $POLICY =~ ^(hybrid|strict|cnsa)$ ]] || die "--policy hybrid|strict|cnsa" ;;
    --probe) PROBE_TLS=${2:-}; shift ;;
    --probe-ssh) PROBE_SSH=${2:-}; shift ;;
    --no-local) LOCAL=0 ;;
    --skip-ports) SKIP_PORTS=${2:-}; shift ;;
    --timeout) TIMEOUT=${2:-4}; shift ;;
    --quiet|-q) QUIET=1 ;;
    --json) JSON_FILE=${2:-}; shift; [[ -n "$JSON_FILE" ]] || die "--json FILE" ;;
    --exit-zero) EXIT_ZERO=1 ;;
    --no-color) C_OK=""; C_WARN=""; C_FAIL=""; C_FIX=""; C_DIM=""; C_B=""; C_0="" ;;
    -h|--help) usage ;;
    -V|--version) echo "$VERSION"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done

if (( APPLICATIONS )); then
  (( APPLICATION_CONFLICT == 0 )) || die "--applications accepts only --json, --quiet, --no-color and --exit-zero"
  [[ -x /usr/bin/python3 ]] || die "--applications requires Python 3"
  ACTION=applications
  dependency_planner
  exit $?
fi

if [[ -n $REMEDIATE ]]; then
  [[ $REMEDIATE == nginx || $REMEDIATE == ssh-client || $REMEDIATE == ssh-server ]] || die "unsupported remediation target"
  (( REMEDIATION_CONFLICT == 0 )) || die "--remediate accepts only --dry-run, --json, --quiet, --no-color and --exit-zero"
  [[ $ACTION != apply ]] || die "targeted --apply unavailable; use --remediate TARGET --dry-run"
  (( DRY_RUN )) || die "--remediate requires --dry-run (preview only)"
  [[ -x /usr/bin/python3 ]] || die "--remediate requires Python 3"
  ACTION=remediation_preview
  dependency_planner
  exit $?
fi

if (( UPGRADE )); then
  [[ $ACTION != rollback && $LOCAL == 1 && -z $PROBE_TLS$PROBE_SSH && $SKIP_PORTS == 22 && $TIMEOUT == 4 ]] ||
    die "--upgrade requires local mode without rollback or probe options"
  [[ $ACTION != apply || ( $DRY_RUN == 0 && $QUIET == 0 ) ]] || die "upgrade apply requires interactive mode"
  [[ -x /usr/bin/python3 ]] || die "--upgrade requires distro Python 3"
  dependency_planner
  exit $?
fi
(( DRY_RUN == 0 )) || die "--dry-run requires --upgrade"
[[ $ACTION == rollback ]] && do_rollback
if [[ -n $JSON_FILE ]]; then JREC=$(mktemp) || die "mktemp failed"; trap 'rm -f "$JREC"' EXIT; fi
[[ $ACTION == apply ]] && ! is_root && die "--apply needs root"
have timeout || die "timeout (coreutils) is required"

detect_openssl
check_platform
if [[ $LOCAL -eq 1 ]]; then
  check_openssl
  check_sshd
  check_ssh_client
  check_nginx
  check_other_services
  check_certs
  check_live
fi
check_remote

printf '\n%sSummary:%s %d OK, %d warning(s), %d failure(s)' "$C_B" "$C_0" "$N_OK" "$N_WARN" "$N_FAIL"
[[ $N_FIX -gt 0 ]] && printf ', %d fix(es) applied - undo with: pqc-check.sh --rollback %s' "$N_FIX" "$(basename "$RUN_DIR")"
printf '\n'
RC=0; [[ $N_WARN -gt 0 ]] && RC=1; [[ $N_FAIL -gt 0 ]] && RC=2
write_json "$RC"
[[ $EXIT_ZERO -eq 1 ]] && exit 0
exit "$RC"
