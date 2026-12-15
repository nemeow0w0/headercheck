#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-https://lab01.mshome.net}"
HTTP_URL="${HTTP_URL:-http://lab01.mshome.net}"
CACERT="${CACERT:-$HOME/secrets/shortlink-tls/tls.crt}"
SCAN_URL="${SCAN_URL:-$BASE_URL}"

FAIL_COUNT=0
PASS_COUNT=0


check_code() {
    local url="$1"
    local expected="$2"
    local actual
    actual=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 --cacert "$CACERT" "$url") || true
    if [ "$actual" -eq "$expected" ]; then
        echo "PASS: $url → $actual"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL: $url → expected $expected, got $actual"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

check_hsts() {
    local url="$1"
    local headers
    headers=$(curl -sSI --max-time 5 --cacert "$CACERT" "$url") || true
    if grep -qi '^strict-transport-security:' <<< "$headers"; then
        echo "PASS: $url has Strict-Transport-Security"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL: $url missing Strict-Transport-Security"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

check_scan() {
    local id=""
    local body=""
    local status=""
    id=$(curl -sS --max-time 5 --cacert "$CACERT" -X POST -H 'Content-Type: application/json' -d "{\"url\":\"$SCAN_URL\"}" "$BASE_URL/api/scans" | jq -r '.id') || true
    if [[ -z "$id" || "$id" == "null" ]]; then
        echo "FAIL: scan $SCAN_URL → could not create scan"
        FAIL_COUNT=$((FAIL_COUNT + 1))
        return
    fi
    for _ in $(seq 1 20); do
        body=$(curl -sS --max-time 5 --cacert "$CACERT" "$BASE_URL/api/scans/$id") || true
        status=$(jq -r '.status' <<< "$body") || true
        if [[ "$status" == "done" || "$status" == "failed" ]]; then
            break
        fi
        sleep 1
    done
    if [[ "$status" == "done" ]]; then
        local grade score
        grade=$(jq -r '.grade' <<< "$body") || true
        score=$(jq -r '.score' <<< "$body") || true
        echo "PASS: scan $SCAN_URL → grade $grade ($score)"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo "FAIL: scan $SCAN_URL → status: $status"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi   
}

check_code "$BASE_URL/" 200
check_code "$BASE_URL/api/scans?limit=1" 200
check_code "$BASE_URL/internal/jobs/claim" 403
check_code "$HTTP_URL/" 301
check_hsts "$BASE_URL/"
check_scan

TOTAL=$((PASS_COUNT + FAIL_COUNT))
echo ""
if [ "$FAIL_COUNT" -eq 0 ]; then
    echo "$PASS_COUNT/$TOTAL PASS"
    exit 0
else
    echo "$PASS_COUNT/$TOTAL PASS, $FAIL_COUNT FAIL"
    exit 1
fi   