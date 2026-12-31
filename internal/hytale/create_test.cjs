const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const html = fs.readFileSync(process.argv[2], 'utf8');
const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
assert.ok(scriptMatch, 'create.html must include an inline script');
const script = scriptMatch[1];

assert.doesNotMatch(html, /id="port"/);

class Element {
  id;
  value = '';
  hidden = false;
  checked = false;
  disabled = false;
  textContent = '';
  handlers = {};
  options = [];
  required = false;

  constructor(id) {
    this.id = id;
  }

  addEventListener(name, fn) {
    if (!this.handlers[name]) {
      this.handlers[name] = [];
    }
    this.handlers[name].push(fn);
  }

  replaceChildren(...options) {
    this.options = options;
    this.value = options[0]?.value || '';
  }

  checkValidity() {
    return this.elements
      .filter((element) => element.required && !element.disabled)
      .every((element) => Boolean(element.value));
  }
}

const elements = Object.fromEntries(
  [...html.matchAll(/id="([^"]+)"/g)].map((match) => [match[1], new Element(match[1])])
);
elements.name.value = 'HytaleRealm';
elements.patchline.value = 'release';
elements.ram.value = '4096';
elements.maxPlayers.value = '100';
elements.name.required = true;
elements.version.required = true;
elements.form.elements = Object.values(elements);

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
    createElement: () => new Element('option'),
  },
  parent,
  navigator: {},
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

function latestDraft() {
  return sent.findLast((message) => message.type === 'naviserver:draft');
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

(async () => {
  listeners.message({ source: parent, data: { type: 'naviserver:init' }, ports: [port] });
  assert.equal(sent.find((message) => message.type === 'naviserver:ready').type, 'naviserver:ready');

  // Unauthenticated first response shows OAuth2 URL & code, schedules poll, keeps draft invalid
  await respond(requests().at(-1), {
    authenticated: false,
    authPending: true,
    verificationUrl: 'https://oauth.accounts.hytale.com/oauth2/device/verify?user_code=HYT-123',
    userCode: 'HYT-123',
    versions: [],
  });
  assert.equal(latestDraft().valid, false);
  assert.equal(elements.authBox.hidden, false);
  assert.equal(elements.authCode.textContent, 'HYT-123');

  // Poll fires and returns authenticated version
  const pollTimer = timers.find((t) => t.delay === 2500);
  assert.ok(pollTimer, 'expected OAuth poll timer');
  pollTimer.fn();
  await tick();
  await respond(requests().at(-1), {
    authenticated: true,
    versions: ['2026.05.13-99ade04'],
  });
  assert.equal(elements.authBox.hidden, true);
  assert.equal(latestDraft().valid, true);
  assert.equal(latestDraft().data.version, '2026.05.13-99ade04');
  assert.equal(latestDraft().data.configuration.ram, 4096);
  assert.equal(latestDraft().data.configuration.MaxPlayers, 100);
  assert.equal(latestDraft().data.configuration.patchline, 'release');
  assert.equal(Object.hasOwn(latestDraft().data.configuration, 'port'), false);

  // Non-pending failure keeps authBox hidden and does NOT schedule another poll timer
  const pollTimersBeforeFail = timers.filter((t) => t.delay === 2500).length;
  await event_patchline_change_or_refresh();
  await respond(requests().at(-1), {
    authenticated: false,
    authPending: false,
    message: '403 Forbidden: account lacks Hytale access',
    versions: [],
  });
  assert.equal(elements.authBox.hidden, true);
  assert.equal(elements.status.textContent, '403 Forbidden: account lacks Hytale access');
  assert.equal(timers.filter((t) => t.delay === 2500).length, pollTimersBeforeFail);

  port.onmessage({ data: { type: 'naviserver:busy', busy: true } });
  assert.equal(elements.name.disabled, true);
  console.log('PASS Hytale iframe auth and draft lifecycle');
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

async function event_patchline_change_or_refresh() {
  elements.patchline.value = 'pre-release';
  for (const handler of elements.patchline.handlers.change || []) {
    handler({ target: elements.patchline });
  }
  await tick();
}
