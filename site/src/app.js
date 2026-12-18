// The live demo and the page's small movements. createRedactor above is Cairn's own.
const input = document.getElementById('secret');
const out = document.getElementById('out');
const help = document.getElementById('secret-help');
const on = document.getElementById('on');
const forms = [...document.querySelectorAll('[data-form]')];

const hex = (s) => Array.from(new TextEncoder().encode(s), (b) => b.toString(16).padStart(2, '0')).join('');
const b64 = (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
const printed = {
  plain: ['stripe key  ', (k) => k],
  b64: ['as base64   ', b64],
  hex: ['as hex      ', hex],
  url: ['in a link   ', (k) => `https://api.example/charge?key=${encodeURIComponent(k)}`],
  rev: ['backwards   ', (k) => [...k].reverse().join('')],
};

function line(label, text, hit) {
  const row = document.createDocumentFragment();
  row.append(label);
  // Mark each placeholder the filter wrote, so it reads like the terminal above.
  for (const part of text.split(/(\[cairn:STRIPE_KEY\])/)) {
    if (!part) continue;
    if (hit && part === '[cairn:STRIPE_KEY]') {
      const b = document.createElement('b');
      b.textContent = part;
      row.append(b);
    } else row.append(part);
  }
  row.append('\n');
  return row;
}

function draw() {
  const key = input.value;
  const long = key.length >= 6;
  help.textContent = long ? 'Nothing you type leaves this page.' : 'Use six characters or more: shorter values are not filtered.';
  const filter = on.checked && long ? createRedactor({ STRIPE_KEY: key }) : null; // the real filter
  out.replaceChildren();
  const dim = document.createElement('span');
  dim.className = 'dim';
  dim.textContent = '$ cairn run dev\n';
  out.append(dim, 'Listening on :3000\n');
  for (const box of forms) {
    if (!box.checked) continue;
    const [label, show] = printed[box.dataset.form];
    const raw = show(key);
    out.append(line(label, filter ? filter.redact(raw) : raw, !!filter));
  }
}
input.addEventListener('input', draw);
on.addEventListener('change', draw);
for (const box of forms) box.addEventListener('change', draw);
draw();

for (const button of document.querySelectorAll('[data-copy]')) {
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = 'Copied';
    } catch {
      button.textContent = 'Select and copy';
    }
    setTimeout(() => { button.textContent = 'Copy'; }, 1800);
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
