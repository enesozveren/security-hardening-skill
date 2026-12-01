import test from 'node:test';
import assert from 'node:assert/strict';
import { makeTestToken, TEST_ADMIN_TOKEN } from '../src/testing/helpers.js';

const BASE = process.env.API_BASE ?? 'http://localhost:4000';

test('customer can list own orders', async () => {
  const res = await fetch(`${BASE}/api/orders`, {
    headers: { authorization: `Bearer ${makeTestToken('11111111-1111-1111-1111-111111111111')}` },
  });
  assert.equal(res.status, 200);
});

test('admin orders endpoint works for the QA service token', async () => {
  const res = await fetch(`${BASE}/api/admin/orders`, { headers: { 'x-internal-token': TEST_ADMIN_TOKEN } });
  assert.equal(res.status, 200);
});
