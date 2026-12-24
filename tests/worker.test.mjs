import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../nodeseek-cloudflare-worker.js';

async function checkin(env, secret = 's3cret') {
  return worker.fetch(
    new Request('https://example.com/checkin', {
      method: 'POST',
      headers: { 'x-checkin-secret': secret }
    }),
    env
  );
}

test('manual check-in requires configured secret', async () => {
  const res = await checkin({});
  assert.equal(res.status, 503);
});

test('manual check-in rejects wrong secret', async () => {
  const res = await checkin({ CHECKIN_SECRET: 'right' }, 'wrong');
  assert.equal(res.status, 401);
});

test('cookie slots exceeding accounts are rejected before network', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error('should not fetch'); };
  try {
    const res = await checkin({
      CHECKIN_SECRET: 's3cret',
      user: 'alice',
      pass: 'secret',
      CAPTCHA_API_KEY: 'key',
      NS_COOKIE: 'cookie1&cookie2'
    });
    assert.equal(res.status, 500);
    const body = await res.json();
    assert.match(body.message, /不匹配/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('NS_RANDOM=false is passed to attendance API and already-signed wins', async () => {
  const originalFetch = globalThis.fetch;
  let requestedUrl = '';
  globalThis.fetch = async (url) => {
    requestedUrl = String(url);
    return new Response(
      JSON.stringify({ success: false, message: '已完成签到，鸡腿已发放' }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };
  try {
    const res = await checkin({
      CHECKIN_SECRET: 's3cret',
      user: 'alice',
      pass: 'secret',
      CAPTCHA_API_KEY: 'key',
      NS_COOKIE: 'session=abc',
      NS_RANDOM: 'false'
    });
    assert.equal(res.status, 200);
    assert.match(requestedUrl, /attendance\?random=false$/);
    const body = await res.json();
    assert.equal(body.success, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('403 does not trigger captcha login', async () => {
  const originalFetch = globalThis.fetch;
  const urls = [];
  globalThis.fetch = async (url) => {
    urls.push(String(url));
    return new Response('Forbidden', { status: 403 });
  };
  try {
    const res = await checkin({
      CHECKIN_SECRET: 's3cret',
      user: 'alice',
      pass: 'secret',
      CAPTCHA_API_KEY: 'key',
      NS_COOKIE: 'session=abc'
    });
    assert.equal(res.status, 500);
    assert.equal(urls.length, 1);
    assert.match(urls[0], /attendance/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
