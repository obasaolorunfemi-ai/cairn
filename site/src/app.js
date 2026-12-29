// What every page shares: copy buttons, entrances and the bar.
for (const button of document.querySelectorAll('[data-copy]')) {
  const label = button.textContent;
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.textContent = 'Copied';
    } catch {
      button.textContent = 'Select and copy';
    }
    setTimeout(() => { button.textContent = label; }, 1800);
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

// The footer name lands each time it comes into view, and rests when it leaves.
const giant = document.querySelector('.giant');
if (!matchMedia('(prefers-reduced-motion: reduce)').matches && 'IntersectionObserver' in window) {
  new IntersectionObserver(([e]) => {
    const seen = e.intersectionRatio >= 0.25;
    if (seen) giant.classList.replace('wait', 'go') || giant.classList.add('go');
    else if (!e.isIntersecting) { giant.classList.remove('go'); giant.classList.add('wait'); }
  }, { threshold: [0, 0.25] }).observe(giant);
}

// A link to a section shows it at once, so nobody lands on content still waiting to fade in.
addEventListener('click', (e) => {
  const hash = e.target.closest('a')?.hash;
  if (hash) for (const el of document.getElementById(hash.slice(1))?.querySelectorAll('.wait') ?? []) el.classList.remove('wait');
});

// The stories drift sideways in a loop. Swiping and dragging work, and it waits for a reader.
const reel = document.querySelector('.reel');
if (reel) {
  const row = reel.firstElementChild;
  const own = [...row.children];
  let at = 0, over = false, until = 0, last = 0, grab = null, near = false, moved = false;
  const wait = (ms) => { until = performance.now() + ms; };
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (!still) {
    for (const card of own) {
      const copy = card.cloneNode(true);
      copy.ariaHidden = 'true';
      for (const a of copy.querySelectorAll('a')) a.tabIndex = -1;
      row.append(copy);
    }
    const step = (now) => {
      const gone = Math.min(now - last, 50);
      last = now;
      const lap = row.children[own.length].offsetLeft - own[0].offsetLeft;
      if (Math.abs(reel.scrollLeft - at) > 2) at = reel.scrollLeft;
      const held = over || grab || now < until || reel.matches(':focus-visible, :has(:focus-visible)');
      if (!held) at += gone * 0.045;
      if (at >= lap) { at -= lap; if (grab) grab.from -= lap; reel.scrollLeft = at; } else if (!held) reel.scrollLeft = at;
      if (near) requestAnimationFrame(step);
    };
    new IntersectionObserver(([e]) => {
      if (e.isIntersecting && !near) { last = performance.now(); requestAnimationFrame(step); }
      near = e.isIntersecting;
    }).observe(reel);
  }
  reel.addEventListener('pointerenter', (e) => { if (e.pointerType === 'mouse') over = true; });
  reel.addEventListener('pointerleave', () => { over = false; });
  for (const name of ['touchstart', 'touchmove', 'touchend', 'wheel']) reel.addEventListener(name, () => wait(4000), { passive: true });
  reel.addEventListener('pointerdown', (e) => {
    moved = false;
    if (e.pointerType === 'mouse' && e.button === 0) grab = { x: e.clientX, from: reel.scrollLeft };
  });
  addEventListener('pointermove', (e) => {
    if (!grab) return;
    if (Math.abs(e.clientX - grab.x) > 5) { moved = true; reel.classList.add('held'); }
    if (moved) reel.scrollLeft = grab.from + grab.x - e.clientX;
  });
  for (const name of ['pointerup', 'pointercancel']) addEventListener(name, () => { grab = null; reel.classList.remove('held'); });
  reel.addEventListener('dragstart', (e) => e.preventDefault());
  reel.addEventListener('click', (e) => { if (moved) e.preventDefault(); }, true);
}

// The bar is clear at the top and gets a ground once the page moves under it.
const bar = document.querySelector('.bar');
const ground = () => bar.classList.toggle('moved', scrollY > 8);
addEventListener('scroll', ground, { passive: true });
ground();

// Glide between sections of this page, but land at once when arriving from another.
if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
  addEventListener('load', () => setTimeout(() => { document.documentElement.style.scrollBehavior = 'smooth'; }, 400));
}

// The small-screen menu closes on a choice, a tap elsewhere or Escape.
const menu = document.querySelector('.menu');
addEventListener('click', (e) => {
  if (menu.open && (e.target.closest('.sheet a') || !menu.contains(e.target))) menu.open = false;
});
addEventListener('keydown', (e) => {
  if (e.key !== 'Escape' || !menu.open) return;
  menu.open = false;
  menu.querySelector('summary').focus();
});
