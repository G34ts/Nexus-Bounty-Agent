#!/usr/bin/env bash
# Cache every NVD 2.0 yearly feed into config/.cache/nvd/.
# Idempotent: a file that already exists at the right size is skipped.
set -u
cd "$(dirname "$0")/.." || exit 1
DEST=config/.cache/nvd
mkdir -p "$DEST"
FAILED=0
for y in $(seq 2002 2026); do
  f="$DEST/nvdcve-2.0-$y.json.gz"
  meta=$(curl -s -m 30 "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$y.meta" 2>/dev/null)
  want=$(printf '%s' "$meta" | tr -d '\r' | awk -F: '/^gzSize:/{print $2}')
  if [ -n "$want" ] && [ -f "$f" ] && [ "$(stat -c%s "$f")" = "$want" ]; then
    echo "skip $y ($want bytes)"
    continue
  fi
  echo "get  $y (${want:-?} bytes)"
  curl -s -m 900 -L "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-$y.json.gz" -o "$f" \
    || { echo "FAIL $y"; FAILED=1; }
  # curl exits 0 on an empty body (a wrong URL, a WAF page). A gz for any NVD
  # year is at least a few hundred KB, so anything smaller is a failed fetch
  # that curl called a success - report it instead of caching a hole.
  have=$(stat -c%s "$f" 2>/dev/null || echo 0)
  if [ "$have" -lt 1000 ]; then
    echo "FAIL $y (wrote $have bytes)"
    rm -f "$f"
    FAILED=1
  fi
done
echo "---"
du -sh "$DEST"
ls -1 "$DEST" | wc -l
exit $FAILED