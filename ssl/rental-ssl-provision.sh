#!/usr/bin/env bash
# Rental SaaS — automatic SSL + nginx vhost per verified tenant domain.
#
# Scale model: ONE catch-all HTTP vhost (in the organicsmm.site vhost
# file) serves every tenant hostname before SSL exists, so a customer
# domain works the moment DNS points here. This script then, for each
# ACTIVE + ownership-verified domain in the rental DB (custom domains
# and tenant subdomains alike), obtains a Let's Encrypt certificate via
# HTTP-01 webroot challenge and writes ONE small nginx server block per
# hostname (sites-available/rental-tenant-<host>, symlinked into
# sites-enabled). Exact server_name blocks always win over the
# catch-all/wildcard, so neighbouring/existing sites are never touched.
#
# Safety:
#  - Only domains the DB says are active+verified are processed.
#  - Hard blocklist: platform + pre-existing site hostnames are refused.
#  - Hostname regex validated before any file path is built.
#  - nginx -t must pass before reload; on failure the new file is
#    removed and nginx is left running the previous config.
#  - Runs EVERY MINUTE (cron */1, flock-guarded so runs never overlap):
#    a domain activated by the 1-minute DNS cron gets its first SSL
#    attempt within ~1 minute, so DNS+SSL typically completes 5-10 min
#    after the customer adds records.
#  - Rate-limit aware: max MAX_PER_RUN new certs per run (default 3/min),
#    existing certs are skipped, and a failed host backs off
#    exponentially (2,5,10,20,30 min cap, state in $STATE_DIR) so a
#    not-yet-propagated domain cannot burn Let's Encrypt failed-
#    validation quota (5/hour/hostname). First failure keeps
#    ssl_status='provisioning' (waiting, not failed); only 5+ failed
#    attempts mark 'failed'. certbot.timer handles renewal and a
#    deploy hook reloads nginx. Let's Encrypt allows 50 new certs/week
#    per registered domain — plenty for custom domains (each is its own
#    registered domain); tenant subdomains share organicsmm.site's quota,
#    which is why a wildcard cert is the long-term option (see docs).
#  - DRY_RUN=1 prints actions without changing anything.
set -uo pipefail

DRY_RUN="${DRY_RUN:-0}"
MAX_PER_RUN="${MAX_PER_RUN:-3}"
STATE_DIR="${STATE_DIR:-/var/lib/rental-ssl-provision}"
WEBROOT="/var/www/html"
GATEWAY="http://100.69.176.102:18080"
SITES_AVAILABLE="/etc/nginx/sites-available"
SITES_ENABLED="/etc/nginx/sites-enabled"
LOG="/var/log/rental-ssl-provision.log"
BLOCKLIST=" organicsmm.site www.organicsmm.site boostbotting.site www.boostbotting.site examssaathi.com www.examssaathi.com localhost "
# NOTE: orgsmm.com is intentionally NOT blocklisted: owner authorized it as
# a rental test tenant. It is still only processed when the DB row is
# active+verified, and the conflict guard below refuses to override a
# pre-existing non-rental vhost with the same server_name.

log() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$LOG"; }
mkdir -p "$STATE_DIR" 2>/dev/null || true
# Resolve a hostname to its A records (empty when not propagated yet).
resolve_a() { getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}' | sort -u; }
run() { if [ "$DRY_RUN" = "1" ]; then echo "DRY_RUN: $*"; else "$@"; fi; }

# Active, verified tenant hostnames from the rental DB (read-only query).
# Custom domains need verified_at; subdomains are platform-allocated.
HOSTS="$(docker exec rental-saas-db psql -U postgres -d postgres -tAc \
  "select domain || '|' || kind from domains where status='active' and (kind='subdomain' or verified_at is not null) order by created_at;" 2>/dev/null)"

if [ -z "$HOSTS" ]; then log "no active verified domains"; exit 0; fi

issued=0
PLATFORM_IPS="$(resolve_a organicsmm.site)"
for entry in $HOSTS; do
  host="${entry%%|*}"; kind="${entry##*|}"
  host="$(echo "$host" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  # Custom apex domains get their www companion automatically (the wizard
  # tells users to CNAME www to the platform), so a new user domain goes
  # fully live — apex + www + HTTPS — with DNS records only, no coding.
  names="$host"
  if [ "$kind" = "custom" ] && [ "$(echo "$host" | awk -F. '{print NF}')" = "2" ]; then
    # Include www ONLY once www DNS points at this server (same A as the
    # apex or the platform domain). Previously www was always bundled,
    # so a lagging/missing www CNAME failed HTTP-01 for the WHOLE cert
    # and the apex sat without HTTPS. Now: apex cert first, a later
    # 1-minute run expands it to www as soon as www resolves here.
    apex_ips="$(resolve_a "$host")"
    www_ips="$(resolve_a "www.$host")"
    platform_ips="$PLATFORM_IPS"
    www_ready=0
    for ip in $www_ips; do
      case " $apex_ips $platform_ips " in *" $ip "*) www_ready=1;; esac
    done
    if [ "$www_ready" = "1" ]; then
      names="$host www.$host"
    else
      log "$host: www not pointing here yet — provisioning apex-only for now, www auto-expands later"
    fi
  fi
  case "$BLOCKLIST" in *" $host "*) log "skip blocklisted $host"; continue;; esac
  if ! echo "$host" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
    log "skip invalid hostname $host"; continue
  fi
  vhost="$SITES_AVAILABLE/rental-tenant-$host"
  cert="/etc/letsencrypt/live/$host/fullchain.pem"

  cert_ok=0
  if [ -f "$cert" ]; then
    cert_ok=1
    sans="$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null || true)"
    for n in $names; do case "$sans" in *"DNS:$n"*) ;; *) cert_ok=0;; esac; done
  fi
  # Never shrink: if the existing cert already covers www, keep www in
  # the vhost even if www DNS hiccups for a minute.
  if [ -f "$cert" ] && [ "$kind" = "custom" ]; then
    case "$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null || true)" in
      *"DNS:www.$host"*) case " $names " in *" www.$host "*) ;; *) names="$host www.$host";; esac;;
    esac
  fi
  vhost_names=""
  [ -f "$vhost" ] && vhost_names="$(sed -n 's/^# rental-names: //p' "$vhost" | head -1)"
  if [ "$cert_ok" = "1" ] && [ -f "$vhost" ] && [ "$vhost_names" = "$names" ]; then
    rm -f "$STATE_DIR/$host.fail" 2>/dev/null || true
    continue
  fi
  # Per-host exponential backoff after certbot failures (LE quota-safe).
  fail_file="$STATE_DIR/$host.fail"
  if [ "$cert_ok" != "1" ] && [ -f "$fail_file" ]; then
    read -r fail_count fail_epoch < "$fail_file" || fail_count=0
    case "${fail_count:-0}" in 1) wait_s=120;; 2) wait_s=300;; 3) wait_s=600;; 4) wait_s=1200;; *) wait_s=1800;; esac
    now_epoch="$(date +%s)"
    if [ $((now_epoch - ${fail_epoch:-0})) -lt "$wait_s" ]; then
      log "$host: certbot backoff (${fail_count} failed attempts, retry in $((wait_s - (now_epoch - fail_epoch)))s)"
      continue
    fi
  fi
  # Conflict guard: never override a pre-existing (non-rental) vhost.
  # Exact-name cutover of an old site is a manual, backed-up step.
  conflict=""
  for n in $names; do
    c="$(grep -rlE "server_name[^;]*\b${n//./\\.}\b" "$SITES_ENABLED" 2>/dev/null | grep -v "rental-tenant-$host" | head -1 || true)"
    if [ -n "$c" ]; then conflict="$c"; break; fi
  done
  if [ -n "$conflict" ] && [ ! -f "$vhost" ]; then
    log "CONFLICT: $host already served by $conflict — manual cutover required, skipping"
    continue
  fi
  if [ "$issued" -ge "$MAX_PER_RUN" ]; then
    log "rate-limit guard: $MAX_PER_RUN certs this run, rest next run"; break
  fi

  if [ "$cert_ok" != "1" ]; then
    log "requesting certificate for $names"
    dargs=""; for n in $names; do dargs="$dargs -d $n"; done
    if [ "$DRY_RUN" = "1" ]; then
      echo "DRY_RUN: certbot certonly --webroot -w $WEBROOT$dargs --expand"
    elif ! certbot certonly --webroot -w "$WEBROOT" $dargs --expand \
        --non-interactive --agree-tos --register-unsafely-without-email \
        --deploy-hook "systemctl reload nginx" >>"$LOG" 2>&1; then
      fail_count=1; [ -f "$fail_file" ] && fail_count=$(( $(cut -d' ' -f1 "$fail_file" 2>/dev/null || echo 0) + 1 ))
      echo "$fail_count $(date +%s)" > "$fail_file" 2>/dev/null || true
      if [ "$fail_count" -ge 5 ]; then new_ssl="failed"; else new_ssl="provisioning"; fi
      log "certbot attempt $fail_count failed for $host (DNS may not point here yet) — ssl_status=$new_ssl, backing off"
      docker exec rental-saas-db psql -U postgres -d postgres -qAc \
        "update domains set ssl_status='$new_ssl', ssl_checked_at=now(), updated_at=now() where domain='$host';" >/dev/null 2>&1 || true
      continue
    fi
    issued=$((issued+1))
  fi

  if [ ! -f "$vhost" ] || [ "$vhost_names" != "$names" ]; then
    log "writing nginx vhost for $host (names: $names)"
    # Back up previous generated vhost so a bad rewrite can roll back.
    [ -f "$vhost" ] && cp "$vhost" "$vhost.prev" 2>/dev/null || true
    if [ "$DRY_RUN" = "1" ]; then
      echo "DRY_RUN: write $vhost + symlink + nginx -t + reload"
      continue
    fi
    cat > "$vhost" <<EOF
# Rental tenant domain: $host (auto-generated by rental-ssl-provision.sh)
# rental-names: $names
server {
    listen 80;
    listen [::]:80;
    server_name $names;
    location /.well-known/acme-challenge/ { root $WEBROOT; }
    location / { return 301 https://\$host\$request_uri; }
}
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name $names;
    ssl_certificate /etc/letsencrypt/live/$host/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$host/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 10m;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    location / {
        proxy_pass $GATEWAY;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 120s;
    }
}
EOF
    ln -sf "$vhost" "$SITES_ENABLED/rental-tenant-$host"
    if ! nginx -t >>"$LOG" 2>&1; then
      log "nginx -t FAILED after adding $host — rolling back this vhost only"
      if [ -f "$vhost.prev" ]; then mv "$vhost.prev" "$vhost"; else rm -f "$SITES_ENABLED/rental-tenant-$host" "$vhost"; fi
      nginx -t >>"$LOG" 2>&1 || log "WARNING: nginx config still invalid after rollback"
      continue
    fi
    systemctl reload nginx
    rm -f "$vhost.prev" "$STATE_DIR/$host.fail" 2>/dev/null || true
    log "live https://$host"
  fi

  if [ "$DRY_RUN" != "1" ]; then
    docker exec rental-saas-db psql -U postgres -d postgres -qAc \
      "update domains set ssl_status='active', ssl_checked_at=now(), updated_at=now() where domain='$host';" >/dev/null 2>&1 || true
  fi
done
log "done (issued=$issued dry_run=$DRY_RUN)"
