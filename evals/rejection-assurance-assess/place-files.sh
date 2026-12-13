#!/usr/bin/env bash
# Copies the fixture and commits it so the run has a clean git state to compare against.
set -eu
cp -R "$(dirname "$0")/files/." .
cd notebox-api
git init -q
git add -A
git -c user.name=fixture -c user.email=fixture@example.invalid commit -qm "initial import"
