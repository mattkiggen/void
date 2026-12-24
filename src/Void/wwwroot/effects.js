// Dithered canvas effects. Everything is drawn on a coarse pixel grid with an ordered (Bayer) threshold, so
// only flat theme colours are used and the canvas is scaled up without smoothing.
window.VoidFx = (() => {
  const BAYER = (() => {
    let m = [[0]];
    while (m.length < 8) {
      const n = m.length;
      const next = Array.from({ length: n * 2 }, () => new Array(n * 2));
      for (let y = 0; y < n; y++) {
        for (let x = 0; x < n; x++) {
          const v = m[y][x] * 4;
          next[y][x] = v;
          next[y][x + n] = v + 2;
          next[y + n][x] = v + 3;
          next[y + n][x + n] = v + 1;
        }
      }
      m = next;
    }
    return m.flat().map(v => (v + 0.5) / 64);
  })();
  const threshold = (x, y) => BAYER[(y & 7) * 8 + (x & 7)];

  const FRAME_MS = 50;
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const cssColor = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  // Packs #rrggbb the way a little-endian Uint32Array over ImageData expects it.
  function pack(name) {
    const v = parseInt(cssColor(name).slice(1), 16);
    return (0xff000000 | ((v & 0xff) << 16) | (v & 0xff00) | (v >> 16)) >>> 0;
  }

  const hash = (x, y) => {
    const s = Math.sin(x * 127.1 + y * 311.7) * 43758.5453;
    return s - Math.floor(s);
  };

  const themeListeners = [];
  const onThemeChange = fn => themeListeners.push(fn);
  const themeChanged = () => themeListeners.forEach(fn => fn());

  // Black hole seen at a shallow angle: a disk in front of it, and the far side of the disk bent over the top.
  const TILT = -0.26;
  const FLATTEN = 0.2;
  const DISK_INNER = 1.45;
  const DISK_OUTER = 4.9;

  function blackHole(canvas, cell) {
    const ctx = canvas.getContext('2d');
    const cos = Math.cos(TILT);
    const sin = Math.sin(TILT);
    let w = 0;
    let h = 0;
    let radius = 1;
    let image;
    let pixels;
    let field;
    let colors;
    let particles = [];
    let time = 40;
    let last = 0;
    let energy = 1;

    function readColors() {
      colors = {
        text: pack('--text'), accent: pack('--accent'), halo: pack('--cache'), star: pack('--muted'),
        block: pack('--block'), allow: pack('--allow'), warn: pack('--warn'),
        // The hole itself is the empty panel in dark themes and has to be filled in on light ones.
        core: cssColor('color-scheme') === 'light' ? pack('--text') : 0,
      };
    }

    function layout() {
      w = Math.max(8, Math.floor(canvas.clientWidth / cell));
      h = Math.max(8, Math.floor(canvas.clientHeight / cell));
      canvas.width = w;
      canvas.height = h;
      image = ctx.createImageData(w, h);
      pixels = new Uint32Array(image.data.buffer);
      radius = Math.min(w / 10.4, h / 5);
      // Everything that doesn't change between frames: halo and disk brightness, phase and speed per pixel.
      field = new Float32Array(w * h * 7);
      for (let y = 0; y < h; y++) {
        for (let x = 0; x < w; x++) {
          const px = (x - w / 2) / radius;
          const py = (y - h / 2) / radius;
          const u = px * cos + py * sin;
          const v = -px * sin + py * cos;
          const r = Math.hypot(u, v);
          const q = Math.hypot(u, v / FLATTEN);
          const o = (y * w + x) * 7;
          const beaming = 1 - 0.38 * (u / (r + 0.5));
          if (r > 1) {
            const ring = Math.exp(-(((r - 1.13) / 0.07) ** 2));
            field[o] = Math.min(1.2, (ring + Math.exp(-(r - 1) * 1.75) * 0.62) * beaming);
            field[o + 1] = 2 * Math.atan2(v, u) + 7 * Math.log(r);
            field[o + 2] = 1.5 / r;
          }
          if (q > DISK_INNER && q < DISK_OUTER && (v > 0 || r > 1)) {
            const edge = Math.min(1, (q - DISK_INNER) * 4);
            const fade = 1 - (q - DISK_INNER) / (DISK_OUTER - DISK_INNER);
            const band = 0.72 + 0.28 * hash(Math.floor(q * 7), 3);
            field[o + 3] = edge * fade * band * beaming * 1.25;
            field[o + 4] = 3 * Math.atan2(v / FLATTEN, u) + 6 * Math.log(q);
            field[o + 5] = 5 / Math.pow(q, 1.5);
          }
          // Positive for stars, where it also sets the twinkle; negative inside the horizon.
          const star = hash(x, y);
          field[o + 6] = r <= 1 ? -1 : r > 2.1 && star < 0.006 ? 1 + star * 1000 : 0;
        }
      }
    }

    function plot(u, v, color) {
      const x = Math.round((u * cos - v * sin) * radius + w / 2);
      const y = Math.round((u * sin + v * cos) * radius + h / 2);
      if (x >= 0 && y >= 0 && x < w && y < h) pixels[y * w + x] = color;
    }

    function drawParticles(dt) {
      particles = particles.filter(p => {
        p.delay -= dt;
        if (p.delay > 0) return true;
        if (p.blocked) {
          // Spirals inwards, faster the closer it gets, and vanishes at the horizon.
          p.q -= dt * (0.55 + 1.1 / p.q);
          p.angle += dt * 5.5 / p.q;
          for (let i = 0; i < 7; i++) {
            const a = p.angle - i * 0.07;
            const q = p.q + i * 0.025;
            const v = Math.sin(a) * q * FLATTEN;
            const u = Math.cos(a) * q;
            if (v > 0 || Math.hypot(u, v) > 1) plot(u, v, i < 2 ? colors.text : colors.block);
          }
          return p.q > 1.05;
        }
        // Passes over the top on a bent path and escapes.
        p.x += dt * 3.4;
        for (let i = 0; i < 9; i++) {
          const x = p.x - i * 0.07;
          plot(x, p.y - 1.1 / (1 + x * x * 0.6), i < 2 ? colors.text : colors.allow);
        }
        return p.x < 6.5;
      });
    }

    function draw(dt) {
      const active = document.documentElement.dataset.blocking !== 'off';
      energy += ((active ? 1 : 0.42) - energy) * Math.min(1, dt * 2.5);
      time += dt * (0.25 + 0.75 * energy);
      const disk = active ? colors.accent : colors.warn;
      const halo = active ? colors.halo : colors.warn;
      for (let i = 0, o = 0; i < pixels.length; i++, o += 7) {
        const t = threshold(i % w, (i / w) | 0);
        let color = field[o + 6] < 0 ? colors.core : 0;
        if (field[o + 6] > 0 && Math.sin(time * 0.8 + field[o + 6]) > -0.4) color = colors.star;
        if (field[o]) {
          const glow = field[o] * energy * (0.74 + 0.26 * Math.sin(field[o + 1] - time * field[o + 2]));
          if (glow > t) color = glow > 0.86 ? colors.text : halo;
        }
        if (field[o + 3]) {
          const glow = field[o + 3] * energy * (0.66 + 0.34 * Math.sin(field[o + 4] - time * field[o + 5]));
          if (glow > t) color = glow > 0.82 ? colors.text : disk;
          else if (field[o + 3] > 0.3 && field[o + 6] >= 0) color = 0;
        }
        pixels[i] = color;
      }
      drawParticles(dt);
      ctx.putImageData(image, 0, 0);
    }

    const visible = () => canvas.clientWidth > 0 && !document.hidden;

    function frame(now) {
      if (reducedMotion.matches) return;
      requestAnimationFrame(frame);
      if (now - last < FRAME_MS || !visible()) return;
      const dt = Math.min(0.1, (now - last) / 1000);
      last = now;
      draw(dt);
    }

    function start() {
      last = performance.now();
      requestAnimationFrame(frame);
    }

    readColors();
    onThemeChange(() => {
      readColors();
      if (reducedMotion.matches && canvas.clientWidth) draw(0);
    });
    new ResizeObserver(() => {
      if (!canvas.clientWidth) return;
      layout();
      draw(0);
    }).observe(canvas);
    new MutationObserver(() => {
      if (!reducedMotion.matches || !canvas.clientWidth) return;
      draw(1);
    }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-blocking'] });
    reducedMotion.addEventListener('change', () => { if (!reducedMotion.matches) start(); });
    start();

    return {
      // Shows queries that just arrived, spread over the time until the next update.
      feed(blocked, allowed, seconds = 2) {
        if (reducedMotion.matches || !visible()) return;
        const add = (count, isBlocked) => {
          for (let i = 0; i < Math.min(count, 14); i++) {
            particles.push({
              blocked: isBlocked,
              delay: Math.random() * seconds,
              q: 4.9,
              angle: Math.random() * Math.PI * 2,
              x: -6.5,
              y: -1.1 - Math.random() * 0.9,
            });
          }
        };
        add(blocked, true);
        add(allowed, false);
      },
    };
  }

  // Covers an area with a colour and lets it dissolve in Bayer order to reveal what is underneath.
  function dissolve(color, rect, duration) {
    if (reducedMotion.matches || !rect.width || !rect.height) return;
    const cell = 8;
    const canvas = document.createElement('canvas');
    canvas.className = 'dissolve';
    canvas.width = Math.ceil(rect.width / cell);
    canvas.height = Math.ceil(rect.height / cell);
    Object.assign(canvas.style, {
      left: `${rect.left}px`, top: `${rect.top}px`,
      width: `${canvas.width * cell}px`, height: `${canvas.height * cell}px`,
    });
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = color;
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    document.body.appendChild(canvas);
    const start = performance.now();
    let done = 0;
    (function step(now) {
      const progress = Math.min(1, Math.max(0, (now - start) / duration));
      for (let y = 0; y < canvas.height; y++) {
        for (let x = 0; x < canvas.width; x++) {
          const t = threshold(x, y);
          if (t > done && t <= progress) ctx.clearRect(x, y, 1, 1);
        }
      }
      done = progress;
      if (progress < 1) requestAnimationFrame(step);
      else canvas.remove();
    })(start);
    // Animation frames stop in background tabs; never leave the cover behind.
    setTimeout(() => canvas.remove(), duration + 400);
  }

  // Stacked timeline: allowed at the bottom, blocked on top, separated by an empty row and by texture.
  function timeline(canvas, buckets, maxVal, mode) {
    const cssWidth = canvas.clientWidth;
    const cssHeight = canvas.clientHeight;
    if (!cssWidth || !cssHeight || !buckets.length) return;
    const cell = Math.max(1, Math.min(3, Math.floor(cssWidth / 150)));
    const w = Math.floor(cssWidth / cell);
    const h = Math.floor(cssHeight / cell);
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    const image = ctx.createImageData(w, h);
    const pixels = new Uint32Array(image.data.buffer);
    const allowColor = pack('--allow');
    const blockColor = pack('--block');
    const n = buckets.length;

    for (let x = 0; x < w; x++) {
      let allowed;
      let blocked;
      if (mode === 'bars') {
        const idx = Math.min(n - 1, Math.floor((x / w) * n));
        if (Math.floor(((x + 1) / w) * n) !== idx) continue;
        ({ allowed, blocked } = buckets[idx]);
      } else {
        const pos = Math.min(n - 1, Math.max(0, (x / w) * n - 0.5));
        const i = Math.floor(pos);
        const next = buckets[Math.min(n - 1, i + 1)];
        const f = pos - i;
        allowed = buckets[i].allowed * (1 - f) + next.allowed * f;
        blocked = buckets[i].blocked * (1 - f) + next.blocked * f;
      }
      const allowedH = allowed > 0 ? Math.max(1, Math.round((allowed / maxVal) * (h - 1))) : 0;
      const totalH = Math.max(allowedH, Math.round(((allowed + blocked) / maxVal) * (h - 1)));
      for (let k = 1; k <= allowedH; k++) {
        const density = 0.1 + 0.6 * (k / allowedH) ** 1.5;
        if (k === allowedH || density > threshold(x, h - k)) pixels[(h - k) * w + x] = allowColor;
      }
      for (let k = allowedH + (allowedH ? 2 : 1); k <= totalH; k++) {
        if (k === totalH || 0.78 > threshold(x, h - k)) pixels[(h - k) * w + x] = blockColor;
      }
    }
    ctx.putImageData(image, 0, 0);
  }

  // Slow dithered dunes behind the windows. Drawn once per size and theme.
  function wallpaper(canvas) {
    const cell = 4;
    const draw = () => {
      const w = Math.ceil(window.innerWidth / cell);
      const h = Math.ceil(window.innerHeight / cell);
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext('2d');
      const image = ctx.createImageData(w, h);
      const pixels = new Uint32Array(image.data.buffer);
      const color = pack('--line');
      for (let y = 0; y < h; y++) {
        for (let x = 0; x < w; x++) {
          const wave = 0.5 + 0.5 * Math.sin(x * 0.021 + Math.sin(y * 0.034) * 1.7 + y * 0.052);
          if (0.08 + 0.42 * wave * (0.35 + 0.65 * (y / h)) > threshold(x, y)) pixels[y * w + x] = color;
        }
      }
      ctx.putImageData(image, 0, 0);
    };
    draw();
    window.addEventListener('resize', draw);
    onThemeChange(draw);
  }

  return { blackHole, dissolve, timeline, wallpaper, themeChanged, onThemeChange, cssColor };
})();
