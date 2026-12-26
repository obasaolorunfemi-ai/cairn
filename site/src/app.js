// What every page shares: copy buttons, entrances and the bar.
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
