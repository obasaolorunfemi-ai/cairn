// The page's isometric drawings, made at build time as plain SVG.
const C = Math.cos(Math.PI / 6);
const n = (v) => +v.toFixed(1);
const at = (x, y, z = 0) => [n((x - y) * C), n((x + y) / 2 - z)];
const pts = (...ps) => ps.map((p) => at(...p).join(',')).join(' ');
const poly = (cls, ...ps) => `<polygon class="${cls}" points="${pts(...ps)}"/>`;
const line = (cls, ...ps) => `<polyline class="${cls}" points="${pts(...ps)}"/>`;
const dot = (cls, x, y, z = 0, r = 3) => { const [a, b] = at(x, y, z); return `<circle class="${cls}" cx="${a}" cy="${b}" r="${r}"/>`; };
// Text lying flat, reading along the x axis.
const flat = (cls, text, x, y, z = 0) => { const [a, b] = at(x, y, z); return `<text class="${cls}" transform="matrix(${n(C * 1000) / 1000} .5 ${-n(C * 1000) / 1000} .5 ${a} ${b})">${text}</text>`; };
// A slab centred on (cx, cy): its top at z + h.
const slab = (cx, cy, z, w, d, h, k = '') => {
  const [a, b, c, e] = [cx - w / 2, cx + w / 2, cy - d / 2, cy + d / 2], t = z + h;
  return poly(`l${k}`, [a, e, t], [b, e, t], [b, e, z], [a, e, z]) + poly(`r${k}`, [b, c, t], [b, e, t], [b, e, z], [b, c, z]) + poly(`t${k}`, [a, c, t], [b, c, t], [b, e, t], [a, e, t]);
};
const square = (cls, s, z = 0) => poly(cls, [-s, -s, z], [s, -s, z], [s, s, z], [-s, s, z]);
const dots = (cx, cy, z, cols, rows, gap) => { let o = ''; for (let i = 0; i < cols; i++) for (let j = 0; j < rows; j++) o += dot('d', cx + (i - (cols - 1) / 2) * gap, cy + (j - (rows - 1) / 2) * gap, z, 1.5); return o; };
const svg = (cls, box, body, label) => `<svg class="${cls}" viewBox="${box}" ${label ? `role="img" aria-label="${label}"` : 'aria-hidden="true"'}>${body}</svg>`;

// Text drawn on a tag lying flat.
const tag = (text, x, y, z = 0) => { const w = text.length * 8.2 + 18; return poly('tag', [x, y, z], [x + w, y, z], [x + w, y + 24, z], [x, y + 24, z]) + flat('tagt', text, x + 9, y + 17, z); };

export const drawings = {
  hero: svg('iso hero-iso', '-330 -260 660 560', `
<defs>
<linearGradient id="gt" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#2f55ff"/><stop offset="1" stop-color="#8fb0ff"/></linearGradient>
<linearGradient id="gl" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#c3d5ff"/><stop offset="1" stop-color="#2447f5"/></linearGradient>
<linearGradient id="gr" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#a9c1ff"/><stop offset="1" stop-color="#1a37dd"/></linearGradient>
</defs>
${square('g', 190)}${square('g soft', 160)}
${line('g', [-190, 60], [-300, 60])}${line('g', [190, -60], [330, -60])}${line('g', [60, 190], [60, 330])}${line('g soft', [-60, -190], [-60, -290])}
${dot('p', 190, -60)}${dot('p', 60, 190)}
${poly('shade', [-140, -140], [165, -140], [165, 165], [-140, 165])}
<g class="s1">${slab(0, 0, 6, 250, 250, 40, ' glow')}${flat('eng', 'ENCRYPTED IN YOUR REPOSITORY', -112, 113, 46)}</g>
<g class="s2">${slab(-6, -6, 74, 184, 184, 34, ' glow')}${flat('eng', 'APPROVED BY A PERSON', -84, 75, 108)}</g>
<g class="s3">${slab(4, -2, 134, 122, 122, 30, ' glow')}${flat('eng', 'NAMES ONLY', -44, 48, 164)}${square('ring', 26, 164)}${dots(0, 0, 164, 4, 4, 9)}</g>
<g class="s4">${line('dash', [-57, -63, 164], [-57, -63, 226])}${line('dash', [65, -63, 164], [65, -63, 226])}${line('dash', [65, 59, 164], [65, 59, 226])}${line('dash', [-57, 59, 164], [-57, 59, 226])}${poly('lid', [-57, -63, 226], [65, -63, 226], [65, 59, 226], [-57, 59, 226])}</g>
${tag('STRIPE_KEY', 205, -72)}${tag('DATABASE_URL', 48, 220)}`, 'A cairn of three glowing slabs: encrypted in your repository, approved by a person, names only. The names STRIPE_KEY and DATABASE_URL lead out of it.'),

  names: svg('iso cell-iso', '-132 -182 264 262', `${square('g', 74)}${slab(0, 0, 0, 110, 110, 58)}${poly('hot', [-26, -26, 58], [26, -26, 58], [26, 26, 58], [-26, 26, 58])}<g class="lift">${[-1.5, -0.5, 0.5, 1.5].flatMap((i) => [-1.5, -0.5, 0.5, 1.5].map((j) => slab(i * 30, j * 30, 92, 15, 15, 9))).join('')}</g>`),
  tasks: svg('iso cell-iso', '-132 -182 264 262', `${square('g', 74)}${slab(-42, -42, 92, 52, 52, 12)}${slab(44, -34, 62, 52, 52, 12)}${slab(-34, 44, 22, 52, 52, 12)}${slab(40, 40, 0, 52, 52, 12)}${dots(-42, -42, 104, 4, 4, 7)}${poly('hot', [26, 26, 12], [54, 26, 12], [54, 54, 12], [26, 54, 12])}${line('path', [-16, -42, 98], [18, -42, 98], [18, -34, 68])}${line('path', [44, -8, 68], [44, 14, 68], [44, 14, 6])}${dot('node', -16, -42, 98)}${dot('node', 44, 14, 6)}`),
  box: svg('iso cell-iso', '-132 -182 264 262', `${square('g', 74)}${slab(0, 0, 0, 112, 112, 10)}${slab(0, 0, 10, 46, 46, 34)}${poly('hot', [-14, -14, 44], [14, -14, 44], [14, 14, 44], [-14, 14, 44])}<g class="lift">${[[-56, -56], [56, -56], [56, 56], [-56, 56]].map(([x, y]) => line('dash', [x, y, 10], [x, y, 112])).join('')}${poly('lid', [-56, -56, 112], [56, -56, 112], [56, 56, 112], [-56, 56, 112])}</g>`),
  signed: svg('iso cell-iso', '-132 -182 264 262', `${square('g', 74)}${[0, 20, 40, 60].map((z) => slab(0, 0, z, 104, 104, 9)).join('')}<g class="lift">${slab(0, 0, 96, 104, 104, 11)}${poly('hot', [-28, -28, 107], [28, -28, 107], [28, 28, 107], [-28, 28, 107])}${dots(0, 0, 107, 5, 5, 8)}</g>`),
};
