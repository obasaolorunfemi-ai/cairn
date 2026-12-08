// The live demo and the page's small movements. createRedactor above is Cairn's own.
const input = document.getElementById('secret');
const screen = document.getElementById('screen');
const task = document.getElementById('task');
const help = document.getElementById('secret-help');

function draw() {
  const key = input.value;
  const long = key.length >= 6;
  help.textContent = long ? 'Nothing you type leaves this page.' : 'Use six characters or more.';
  if (!long) return;
  task.textContent = key;
  screen.textContent = createRedactor({ STRIPE_KEY: key }).redact(key); // what the real filter prints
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
