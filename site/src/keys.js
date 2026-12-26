// The key window, as a working picture of what is planned. It keeps nothing and sends nothing.
const services = {
  Stripe: { v: 'STRIPE_KEY', hint: 'Find it at dashboard.stripe.com, under Developers, then API keys.', ok: /^(sk|rk)_/, starts: 'sk_ or rk_' },
  Paystack: { v: 'PAYSTACK_SECRET_KEY', hint: 'Find it at dashboard.paystack.com, under Settings, then API Keys & Webhooks.', ok: /^sk_/, starts: 'sk_' },
  OpenAI: { v: 'OPENAI_API_KEY', hint: 'Find it at platform.openai.com, under API keys.', ok: /^sk-/, starts: 'sk-' },
  Anthropic: { v: 'ANTHROPIC_API_KEY', hint: 'Find it in the Claude Console, under API keys.', ok: /^sk-ant-/, starts: 'sk-ant-' },
  Supabase: { v: 'SUPABASE_SERVICE_ROLE_KEY', hint: 'Find it in your Supabase project settings, under API keys.' },
  Other: { v: '', hint: 'Copy it from the service’s own website.' },
};
const needs = ['STRIPE_KEY', 'OPENAI_API_KEY'];
const found = [['Stripe', 'STRIPE_KEY'], ['Supabase', 'SUPABASE_SERVICE_ROLE_KEY'], ['Database', 'DATABASE_URL']];
const view = document.getElementById('kw-view');
const talk = document.getElementById('kw-chat');
const tabs = [...document.querySelectorAll('[data-screen]')];
const esc = (s) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const cap = (n) => n + (/key$/i.test(n) ? '' : ' key');

const fresh = () => ({
  screen: 'add', keys: [{ label: 'OpenAI', v: 'OPENAI_API_KEY', when: 'Added 3 days ago' }],
  svc: 'Stripe', custom: '', value: '', error: '', warned: false, replacing: false,
  asking: '', notice: '', answer: '', trash: true, touchFor: '', stopped: false,
});
let s = fresh();
const has = (v) => s.keys.some((k) => k.v === v);
const put = (add) => add.concat(s.keys.filter((k) => !add.some((a) => a.v === k.v)));
const varName = () => services[s.svc].v
  || s.custom.trim().toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').replace(/^(\d)/, 'KEY_$1') || 'YOUR_KEY_NAME';

const screens = {
  add: () => `
    <div><h3>${s.replacing ? 'Replace a key' : s.svc === 'Stripe' && !has('STRIPE_KEY') ? 'Add your Stripe key' : 'Add a key'}</h3>
    <p class="mute">Paste it here, not in the chat. Your AI agent never gets it from this window.</p></div>
    <form novalidate>
      <div class="fld"><label for="kw-svc">Which service is it for?</label>
        <select id="kw-svc" class="f">${Object.keys(services).map((n) => `<option value="${n}"${n === s.svc ? ' selected' : ''}>${n === 'Other' ? 'Something else' : n}</option>`).join('')}</select></div>
      ${s.svc === 'Other' ? `<div class="fld"><label for="kw-name">What do you call it?</label><input id="kw-name" class="f" type="text" autocomplete="off" placeholder="Weather service" value="${esc(s.custom)}"></div>` : ''}
      <div class="fld"><label for="kw-val">The key</label>
        <input id="kw-val" class="f" type="password" autocomplete="off" aria-describedby="kw-hint kw-err" value="${esc(s.value)}">
        <p id="kw-hint" class="mute">${esc(services[s.svc].hint)}</p>
        <p id="kw-err" class="bad" role="alert">${esc(s.error)}</p></div>
      <div class="row"><button class="btn main" id="kw-save">${s.warned ? 'Save anyway' : 'Save key'}</button><button type="button" class="btn bare" data-do="list">Cancel</button></div>
      <p class="mute">Your app will find it as <code id="kw-var">${varName()}</code></p>
    </form>
    <div class="row far"><span>Already have a <code>.env</code> file?</span><button type="button" class="btn tint" data-do="import">Bring in its keys</button></div>`,
  import: () => `
    <div><h3>3 keys found in your .env file</h3><p class="mute">Cairn shows their names only, never the keys themselves.</p></div>
    <ul>${found.map(([l, v]) => `<li class="spread"><b>${l}</b><code>${v}</code></li>`).join('')}</ul>
    <label class="tick"><input type="checkbox" id="kw-trash"${s.trash ? ' checked' : ''}><span>Move the old file to the Trash afterwards. Anything on this computer can read it, including your AI agent.</span></label>
    <div class="row"><button type="button" class="btn main" data-do="bring">Add all 3 keys</button><button type="button" class="btn bare" data-do="add">Back</button></div>`,
  keys: () => `
    <div class="row spread"><h3>Your keys</h3><button type="button" class="btn main" data-do="add">Add a key</button></div>
    <p class="note-in" role="status">${esc(s.notice)}</p>
    ${needs.every(has) && !s.answer ? '<div class="ask row spread"><span>“Start my app” is waiting for your answer</span><button type="button" class="btn plain" data-do="review">Review</button></div>' : ''}
    ${s.keys.length ? '' : '<p class="mute">No keys yet. Add one and your app can use it without your AI agent being handed it.</p>'}
    <ul>${s.keys.map((k) => `<li><div><b>${esc(k.label)}</b><p class="mute">${k.when} · ${s.answer === 'yes' && needs.includes(k.v) ? 'Used by Start my app' : 'Not used by anything yet'}</p></div>${s.asking === k.v
      ? `<div class="row"><span>Remove it? This can’t be undone.</span><button type="button" class="btn tint" data-do="remove" data-key="${k.v}">Remove</button><button type="button" class="btn bare" data-do="keep">Keep</button></div>`
      : `<div class="row"><button type="button" class="btn bare" data-do="replace" data-key="${k.v}" aria-label="Replace ${esc(cap(k.label))}">Replace</button><button type="button" class="btn bare" data-do="ask" data-key="${k.v}" aria-label="Remove ${esc(cap(k.label))}">Remove</button></div>`}</li>`).join('')}</ul>
    <div class="row far"><p class="mute">Unlocked for up to 8 hours. Things you’ve allowed can use your keys until then.</p><button type="button" class="btn tint" data-do="lock">Lock now</button></div>`,
  approve: () => `
    <div><h3>Allow “Start my app”?</h3><p class="mute">Your AI agent asked for this just now. Say yes only if you expected it.</p></div>
    <div><h4>It will be able to use</h4><div class="row"><span class="pill">Stripe key</span><span class="pill">OpenAI key</span></div></div>
    <div><h4>What this means</h4><p>Your app gets these two keys while it runs. If what it runs or the keys it uses change, Cairn asks you again.</p>
    <p class="mute">Cairn can’t check your app’s code. If your AI agent changes that code, the app could misuse the keys.</p></div>
    <details><summary>Show the exact command</summary><code>npm run dev</code></details>
    <div class="row far start"><button type="button" class="btn main" data-do="allow">Allow with Touch ID</button><button type="button" class="btn tint" data-do="deny">Don’t allow</button></div>`,
  touch: () => `<div class="mid">
    <svg aria-hidden="true" width="80" height="80" viewBox="0 0 24 24" fill="none" stroke="#0a1ce9" stroke-width="1.3" stroke-linecap="round"><path d="M5 9a7.5 7.5 0 0 1 14 0"/><path d="M4.500 15c.6-1.400.7-2.600.7-3.600a6.800 6.800 0 0 1 13.600 0c0 2-.1 3.700-.6 5.300"/><path d="M7 18.500c.9-2 1.200-4.300 1.200-7a3.800 3.800 0 0 1 7.600 0c0 3-.3 5.700-1.300 8.200"/><path d="M10.200 20.500c1.200-2.700 1.700-5.700 1.700-9"/></svg>
    <h3>${s.touchFor === 'unlock' ? 'Touch ID to unlock your keys' : 'Touch ID to allow “Start my app”'}</h3><p class="mute">Only a person at this computer can do this.</p>
    <div class="row"><button type="button" class="btn main" data-do="touched">Pretend I touched it</button><button type="button" class="btn bare" data-do="untouched">Cancel</button></div></div>`,
  locked: () => `<div class="mid"><h3>Your keys are locked</h3><p class="mute">Nothing can use them until you unlock. Anything Cairn was running has been stopped.</p>
    <button type="button" class="btn main" data-do="unlock">Unlock with Touch ID</button></div>`,
};

function chat() {
  const out = [['You', 'Let customers pay by card.']];
  const say = (from, text) => out.push([from, text]);
  if (!has('STRIPE_KEY')) say('Agent', 'I need your Stripe key for that. Cairn has opened a window: please add it there, not here.');
  else {
    say('Agent', 'I need your Stripe key for that. Please add it in Cairn.');
    say('Cairn', 'STRIPE_KEY is saved. Its value is not shown.');
    if (!has('OPENAI_API_KEY')) say('Agent', 'The app also needs your OpenAI key. Please add it in Cairn.');
    else {
      say('Agent', 'Thanks. I’ve asked Cairn to start your app.');
      if (s.screen === 'locked' || s.touchFor === 'unlock') say('Cairn', 'Locked. Nothing can run until a person unlocks it.');
      else if (s.answer === 'yes' && s.stopped) say('Cairn', 'Unlocked. “Start my app” was stopped. It can be started again without asking.');
      else if (s.answer === 'yes') { say('Cairn', 'Allowed. “Start my app” is running.'); say('Agent', 'Your app is running. Try a test payment.'); }
      else if (s.answer === 'no') say('Cairn', 'Not allowed. Nothing was started.');
      else say('Cairn', 'Waiting for a person to answer.');
    }
  }
  return out;
}

function draw() {
  view.innerHTML = screens[s.screen]();
  talk.innerHTML = chat().map(([who, text]) => `<p class="${who === 'Cairn' ? 'us' : ''}"><b>${who}</b>${text}</p>`).join('');
  const at = s.screen === 'import' ? 'add' : s.screen === 'touch' && s.touchFor === 'allow' ? 'approve' : ['touch', 'locked'].includes(s.screen) ? 'keys' : s.screen;
  for (const t of tabs) t.setAttribute('aria-pressed', String(t.dataset.screen === at));
}
// Move on, and take the keyboard and the screen reader along.
function go(change) {
  s = { ...s, error: '', warned: false, value: '', asking: '', notice: '', ...change };
  draw();
  const h = view.querySelector('h3');
  h.tabIndex = -1;
  h.focus({ preventScroll: true });
}

const acts = {
  list: () => go({ screen: 'keys', replacing: false }),
  add: () => go({ screen: 'add', replacing: false, custom: '', svc: !has('STRIPE_KEY') ? 'Stripe' : !has('OPENAI_API_KEY') ? 'OpenAI' : 'Paystack' }),
  import: () => go({ screen: 'import' }),
  bring: () => go({ screen: 'keys', keys: put(found.map(([label, v]) => ({ label, v, when: 'Added just now' }))), notice: s.trash ? '3 keys added. The old .env file is in the Trash; empty it to finish.' : '3 keys added. Your .env file still has them in plain text.' }),
  review: () => go({ screen: 'approve' }),
  replace: (v) => { const { label } = s.keys.find((k) => k.v === v); go({ screen: 'add', replacing: true, svc: services[label] ? label : 'Other', custom: services[label] ? '' : v === 'DATABASE_URL' ? 'Database URL' : label }); },
  ask: (v) => { s.asking = v; s.notice = ''; draw(); view.querySelector('[data-do=remove]').focus({ preventScroll: true }); },
  keep: () => go({}),
  remove: (v) => go({ keys: s.keys.filter((k) => k.v !== v), answer: needs.includes(v) ? '' : s.answer, notice: `${cap(s.keys.find((k) => k.v === v).label)} removed. If it may have leaked, also cancel it with the service.` }),
  allow: () => go({ screen: 'touch', touchFor: 'allow' }),
  deny: () => go({ screen: 'keys', answer: 'no', notice: 'Not allowed. Nothing was started.' }),
  lock: () => go({ screen: 'locked', stopped: true }),
  unlock: () => go({ screen: 'touch', touchFor: 'unlock' }),
  touched: () => go(s.touchFor === 'unlock' ? { screen: 'keys', touchFor: '', notice: 'Unlocked.' } : { screen: 'keys', touchFor: '', answer: 'yes', stopped: false, notice: 'Allowed. Your app is starting.' }),
  untouched: () => go({ screen: s.touchFor === 'unlock' ? 'locked' : 'approve', touchFor: '' }),
};
view.addEventListener('click', (e) => {
  const b = e.target.closest('[data-do]');
  if (b) acts[b.dataset.do](b.dataset.key);
});
view.addEventListener('input', ({ target: t }) => {
  if (t.id === 'kw-trash') { s.trash = t.checked; return; }
  if (t.id === 'kw-svc') {
    Object.assign(s, { svc: t.value, error: '', warned: false, replacing: false });
    draw();
    document.getElementById('kw-svc').focus({ preventScroll: true });
    return;
  }
  if (t.id === 'kw-name') { s.custom = t.value; document.getElementById('kw-var').textContent = varName(); }
  if (t.id === 'kw-val') { s.value = t.value; s.warned = false; document.getElementById('kw-save').textContent = 'Save key'; }
  s.error = '';
  document.getElementById('kw-err').textContent = '';
});
view.addEventListener('submit', (e) => {
  e.preventDefault();
  const d = services[s.svc];
  const val = s.value.trim();
  const stop = (error, warned = false, id = 'kw-val') => { Object.assign(s, { error, warned }); draw(); document.getElementById(id).focus({ preventScroll: true }); };
  if (s.svc === 'Other' && !/[a-z0-9]/i.test(s.custom)) return stop('Give it a name first, so you can find it later.', false, 'kw-name');
  if (!val) return stop('Paste the key first.');
  if (/^(Stripe|Paystack)$/.test(s.svc) && /^pk_/.test(val)) return stop(`That’s ${s.svc}’s public key. You need the secret one, which starts with sk_.`);
  if (d.ok && !d.ok.test(val) && !s.warned) return stop(`${s.svc} keys usually start with ${d.starts}. Check you copied the right one, or save it anyway.`, true);
  const label = s.svc === 'Other' ? s.custom.trim() : s.svc;
  go({ screen: 'keys', custom: '', replacing: false, keys: put([{ label, v: varName(), when: s.replacing ? 'Replaced just now' : 'Added just now' }]), notice: `${cap(label)} saved.${val === s.value ? '' : ' We removed a stray space.'}` });
});
// The three steps above the window. Jumping ahead fills in what that step needs.
for (const t of tabs) {
  t.addEventListener('click', () => {
    const to = t.dataset.screen;
    if (to === 'add') acts.add();
    else if (to === 'keys') go({ screen: 'keys', touchFor: '', replacing: false });
    else go({ screen: 'approve', touchFor: '', answer: '', stopped: false, keys: put([['Stripe', needs[0]], ['OpenAI', needs[1]]].filter(([, v]) => !has(v)).map(([label, v]) => ({ label, v, when: 'Added just now' }))) });
  });
}
draw();
