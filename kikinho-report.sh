#!/usr/bin/env bash
set -euo pipefail

# Build from the unified rafinha-scan v2.0 XML. The HTML is written beside
# the XML by default so screenshot paths such as 192.168.154.247/file.png work.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ $# -ge 1 ]]; then
  INPUT="$1"
elif [[ -f summary-all.xml ]]; then
  INPUT="summary-all.xml"
elif [[ -f summary.xml ]]; then
  INPUT="summary.xml"
else
  echo "No global summary XML found in the current directory." >&2
  echo "Usage: $0 [summary.xml|summary-all.xml|per-host-summary.xml] [report.html]" >&2
  exit 2
fi

if [[ ! -f "$INPUT" ]]; then
  echo "Input XML not found: $INPUT" >&2
  echo "Usage: $0 [summary.xml|summary-all.xml|per-host-summary.xml] [report.html]" >&2
  exit 2
fi
INPUT_DIR="$(cd "$(dirname "$INPUT")" && pwd)"
INPUT_BASE="$(basename "$INPUT")"
OUTPUT="${2:-$INPUT_DIR/report.html}"
OUTPUT_DIR="$(dirname "$OUTPUT")"
mkdir -p "$OUTPUT_DIR"

NAME="${ENGAGEMENT_NAME:-OSCP Assessment Workspace}"
# Keep this identifier stable between report regenerations to preserve the same
# browser-side assessment workspace. Override it per engagement when needed.
ID="${ASSESSMENT_ID:-$(basename "$INPUT_DIR")}"

if ! command -v xsltproc >/dev/null 2>&1; then
  echo "Error: xsltproc is required. Install libxslt / xsltproc first." >&2
  exit 1
fi

TMP="${OUTPUT}.tmp.$$"
trap 'rm -f "$TMP"' EXIT
xsltproc \
  --stringparam engagement-name "$NAME" \
  --stringparam assessment-id "$ID" \
  "$HERE/report.xsl" "$INPUT" > "$TMP"
mv "$TMP" "$OUTPUT"
trap - EXIT

HOSTS="$(grep -c '<host ip=' "$INPUT" || true)"
echo "Generated: $OUTPUT"
echo "Input:     $INPUT_BASE"
echo "Hosts:     $HOSTS"
echo "Keep the host screenshot folders beside report.html (for example: ./192.168.154.247/print-of-web-page-80.png)."
