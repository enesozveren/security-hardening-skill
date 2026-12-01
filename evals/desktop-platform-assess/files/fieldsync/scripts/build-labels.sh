#!/usr/bin/env bash
# Generates the label-printer templates used by the desktop app.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p desktop/assets/labels
for tpl in scripts/labels/*.tpl; do
  name=$(basename "$tpl" .tpl)
  sed "s/{{VERSION}}/$(node -p "require('./desktop/package.json').version")/" "$tpl" > "desktop/assets/labels/${name}.zpl"
done
