// The live demo and the page's small movements. createRedactor above is Cairn's own.
const input = document.getElementById('secret');
const rows = document.getElementById('rows');
const score = document.getElementById('score');
const b64 = (v) => btoa(String.fromCharCode(...new TextEncoder().encode(v)));
const WAYS = [
  ['as it is', (v) => v],
  ['base64', (v) => b64(`key=${v}`)],
  ['hex', (v) => Array.from(new TextEncoder().encode(v), (b) => b.toString(16).padStart(2, '0')).join('')],
  ['in a URL', (v) => `?token=${encodeURIComponent(v)}`],
  ['backwards', (v) => [...v].reverse().join('')],
  ['in JSON', (v) => JSON.stringify({ key: v })],
  ['spaced out', (v) => [...v].join(' ')],
  ['in two halves', (v) => `${v.slice(0, v.length >> 1)} + ${v.slice(v.length >> 1)}`],
];

function draw() {
  const secret = input.value;
  rows.textContent = '';
  if (secret.length < 6) {
    score.replaceChildren('Six letters', document.createElement('br'), 'or more.');
    return;
  }
  const redactor = createRedactor({ STRIPE_KEY: secret });
  let caught = 0;
  for (const [name, change] of WAYS) {
    const printed = change(secret);
    const shown = redactor.redact(printed);
    const ok = shown !== printed;
    if (ok) caught++;
    const row = document.createElement('div');
    row.className = ok ? 'caught' : 'leaked';
    const dt = document.createElement('dt');
    dt.textContent = ok ? name : `${name}, gets through`;
    const dd = document.createElement('dd');
    const code = document.createElement('code');
    code.textContent = shown;
    dd.append(code);
    row.append(dt, dd);
    rows.append(row);
  }
  score.replaceChildren(`${caught} caught.`, document.createElement('br'), `${WAYS.length - caught} through.`);
}
input.addEventListener('input', draw);
draw();

const stages = [...document.querySelectorAll('.stage')];
for (const stage of stages) {
  stage.addEventListener('click', () => {
    for (const s of stages) {
      const open = s === stage;
      s.classList.toggle('open', open);
      s.querySelector('button').setAttribute('aria-expanded', String(open));
    }
  });
}

// Entrances. Content is visible without this; only what is still below the screen is held back.
if (!matchMedia('(prefers-reduced-motion: reduce)').matches && 'IntersectionObserver' in window) {
  const seen = new IntersectionObserver((entries) => {
    let n = 0;
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      e.target.style.transitionDelay = `${n++ * 70}ms`;
      e.target.classList.remove('wait');
      seen.unobserve(e.target);
    }
  }, { rootMargin: '0px 0px -8% 0px' });
  for (const el of document.querySelectorAll('.in')) {
    if (el.getBoundingClientRect().top > innerHeight) {
      el.classList.add('wait');
      seen.observe(el);
    }
  }
}
