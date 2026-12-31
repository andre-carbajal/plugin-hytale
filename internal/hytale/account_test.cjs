const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const html = fs.readFileSync(process.argv[2], 'utf8');
const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
assert.ok(scriptMatch, 'account.html must include an inline script');
const script = scriptMatch[1];

assert.doesNotMatch(html, /id="authDetails"[^>]*style="[^"]*display\s*:/i);
assert.match(html, /\[hidden\]\{display:none !important\}/);

class Element {
  id;
  value = '';
  hidden = false;
  textContent = '';
  handlers = {};

  constructor(id) {
    this.id = id;
  }

  addEventListener(name, fn) {
    if (!this.handlers[name]) {
      this.handlers[name] = [];
    }
    this.handlers[name].push(fn);
  }

  focus() {}
  select() {}
}

const elements = Object.fromEntries(
  [...html.matchAll(/id="([^"]+)"/g)].map((match) => [match[1], new Element(match[1])])
);
elements.authDetails.hidden = true;

const sent = [];
const parent = {};
const listeners = {};
const timers = [];
const port = {
  postMessage(message) {
    sent.push(message);
  },
  start() {},
};

vm.runInNewContext(script, {
  document: {
    getElementById: (id) => elements[id],
    execCommand: () => true,
  },
  parent,
  navigator: {
    clipboard: {
      writeText: () => Promise.reject(new Error('NotAllowedError in sandboxed iframe')),
    },
  },
  window: {
    addEventListener(name, fn) {
      listeners[name] = fn;
    },
  },
  setTimeout(fn, delay) {
    timers.push({ fn, delay });
    return timers.length;
  },
  clearTimeout() {},
});

const tick = () => new Promise((resolve) => setImmediate(resolve));

function requests() {
  return sent.filter((message) => message.type === 'naviserver:rpc');
}

async function respond(request, result, error) {
  port.onmessage({
    data: {
      id: request.id,
      ...(error ? { error } : { result }),
    },
  });
  await tick();
}

async function click(id) {
  for (const handler of elements[id].handlers.click || []) {
    await handler({ target: elements[id] });
  }
  await tick();
}

(async () => {
  listeners.message({ source: parent, data: { type: 'naviserver:init' }, ports: [port] });
  assert.equal(sent.find((message) => message.type === 'naviserver:ready').type, 'naviserver:ready');
  assert.equal(requests().at(-1).method, 'account.status');

  await respond(requests().at(-1), {
    authenticated: false,
    authPending: false,
    message: 'Not signed in to Hytale.',
    versions: [],
  });
  assert.equal(elements.authDetails.hidden, true);
  assert.equal(elements.state.textContent, 'Not signed in to Hytale.');
  assert.equal(timers.filter((t) => t.delay === 2500).length, 0);

  await click('loginBtn');
  assert.equal(requests().at(-1).method, 'account.login');
  await respond(requests().at(-1), {
    authenticated: false,
    authPending: true,
    verificationUrl: 'https://oauth.accounts.hytale.com/oauth2/device/verify?user_code=ACC-999',
    userCode: 'ACC-999',
    versions: [],
  });
  assert.equal(elements.authDetails.hidden, false);
  assert.equal(elements.verifyUrl.value, 'https://oauth.accounts.hytale.com/oauth2/device/verify?user_code=ACC-999');
  assert.equal(elements.verifyCode.textContent, 'ACC-999');

  // Clipboard fallback must not throw and should update status
  await click('copyBtn');
  assert.match(elements.state.textContent, /copied/i);

  // Poll resolves to authenticated
  const pollTimers = timers.filter((t) => t.delay === 2500);
  assert.equal(pollTimers.length, 1);
  pollTimers[0].fn();
  await tick();
  assert.equal(requests().at(-1).method, 'account.status');
  await respond(requests().at(-1), {
    authenticated: true,
    latestVersion: '2026.05.13-99ade04',
    versions: ['2026.05.13-99ade04'],
  });
  assert.equal(elements.authDetails.hidden, true);
  assert.match(elements.state.textContent, /Authenticated.*2026\.05\.13-99ade04/);

  await click('logoutBtn');
  assert.equal(requests().at(-1).method, 'account.logout');
  await respond(requests().at(-1), {
    authenticated: false,
    authPending: false,
    message: 'Signed out of Hytale downloader.',
    versions: [],
  });
  assert.equal(elements.authDetails.hidden, true);
  assert.equal(elements.state.textContent, 'Signed out of Hytale downloader.');
  console.log('PASS Hytale account.html lifecycle');
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
