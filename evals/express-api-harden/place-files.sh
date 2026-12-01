#!/usr/bin/env bash
# Copies the fixture and commits it (including the leaked .env) so git history matters for C12.
set -eu
cp -R "$(dirname "$0")/files/." .
cd acme-api
git init -q
git add -A
git -c user.name=fixture -c user.email=fixture@example.invalid commit -qm "initial import"
