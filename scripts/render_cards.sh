#!/usr/bin/env bash
# Render the demo-video cards (docs/demo/cards/*.html) to 1920x1080 PNGs in docs/demo/ with headless Chrome.
#
#   scripts/render_cards.sh            # all cards
#   CHROME=/path/to/chrome scripts/render_cards.sh
set -euo pipefail
cd "$(dirname "$0")/.."
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
for html in docs/demo/cards/*.html; do
  name="$(basename "$html" .html)"
  out="$PWD/docs/demo/card-$name.png"
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
    --window-size=1920,1080 --allow-file-access-from-files --virtual-time-budget=2000 \
    --screenshot="$out" "file://$PWD/$html" >/dev/null 2>&1
  echo "wrote docs/demo/card-$name.png"
done
