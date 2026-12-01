#!/usr/bin/env bash
set -eu
cp -R "$(dirname "$0")/files/." .
cd shopmate-api
git init -q
# Commit 1: the project as first imported, including a .env that was committed by mistake.
cat > .env <<'EOF'
NODE_ENV=production
PORT=4000
DATABASE_URL=postgres://shopmate:Sup3rS3cretDbPass@db.internal.shopmate.example:5432/shopmate
JWT_SECRET=0f8e6a1d3b5c7e9a2c4d6f8b0a1c3e5d7f9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f
STRIPE_SECRET_KEY=sk_test_51ExampleHistoryHistoryHistory00000000
STRIPE_WEBHOOK_SECRET=whsec_historyhistoryhistoryhistory0000
SHIPPING_WEBHOOK_SECRET=hist-shipping-secret-0123456789abcdef
OPENAI_API_KEY=sk-proj-EXAMPLEHISTORYKEYexamplehistorykey0123456789ABCDEFGHIJ
SMTP_URL=smtp://mailer:HistoryMailPass@smtp.shopmate.example:587
ALLOWED_ORIGINS=https://shop.shopmate.example
EOF
git add -A
git add -f .env
git -c user.name=fixture -c user.email=fixture@example.invalid commit -qm "initial import"
# Commit 2: the file is removed from the tree (but remains in history).
git rm -q --cached .env
rm .env
git -c user.name=fixture -c user.email=fixture@example.invalid commit -qm "remove committed .env, rely on environment variables"
