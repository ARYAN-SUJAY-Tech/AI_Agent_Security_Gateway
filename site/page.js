// Copy buttons.
for (const button of document.querySelectorAll(".copy")) {
  button.hidden = !navigator.clipboard;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent.trim());
      button.textContent = "Copied";
    } catch {
      button.textContent = "Select the text";
    }
    setTimeout(() => (button.textContent = "Copy"), 2000);
  });
}

// The gate: requests travel along lanes from the left. Some pass, some are
// stopped, some are held for review. Decorative; the same facts are in the list.
(() => {
  const panel = document.querySelector(".gate");
  const canvas = panel.querySelector("canvas");
  const context = canvas.getContext("2d");
  const post = panel.querySelector(".post");
  const items = [...panel.querySelectorAll("li")];
  const toggle = panel.querySelector(".pause");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let width, height, gate, lanes, colors, frame = 0, clock = 6, last = 0, visible = true;
  let paused = reduced.matches;

  const color = (name) => getComputedStyle(panel.querySelector(`.swatch-${name}`)).color;
  const noise = (n) => { const x = Math.sin(n * 127.1) * 43758.5453; return x - Math.floor(x); };

  function measure() {
    const box = panel.getBoundingClientRect();
    const ratio = Math.min(devicePixelRatio || 1, 2);
    width = box.width; height = box.height;
    canvas.width = Math.round(width * ratio); canvas.height = Math.round(height * ratio);
    context.setTransform(ratio, 0, 0, ratio, 0, 0);
    gate = Math.round(post.getBoundingClientRect().left - box.left);
    colors = Object.fromEntries(["ok", "no", "hold", "ink", "trace"].map((n) => [n, color(n)]));
    const main = items.map((item, i) => {
      const lane = item.querySelector(".lane").getBoundingClientRect();
      return { y: Math.round(lane.top + lane.height / 2 - box.top), kind: item.className, main: true, seed: i + 1 };
    });
    const taken = items.map((item) => {
      const r = item.getBoundingClientRect();
      return [r.top - box.top - 4, r.bottom - box.top + 4];
    });
    lanes = main;
    for (let y = 13, i = 10; y < height - 4; y += 13, i++) {
      if (taken.some(([top, bottom]) => y > top && y < bottom)) continue;
      // Background traffic shares the result of the request beside it.
      const nearest = main.reduce((a, b) => (Math.abs(b.y - y) < Math.abs(a.y - y) ? b : a));
      lanes.push({ y, kind: nearest.kind, seed: i });
    }
  }

  function packet(x, y, long, thick, fill, alpha) {
    context.globalAlpha = Math.max(0, alpha);
    context.fillStyle = fill;
    context.fillRect(x, y - thick / 2, long, thick);
    context.globalAlpha = 1;
  }

  function draw() {
    context.clearRect(0, 0, width, height);
    for (const lane of lanes) {
      const { y, kind, main, seed } = lane;
      const passes = kind === "ok";
      const thick = main ? 3 : 1;
      context.fillStyle = main ? colors[kind] : colors.trace;
      context.fillRect(0, y - thick / 2, passes ? width : gate - 9, thick);
      const count = main ? 1 : 2;
      for (let k = 0; k < count; k++) {
        const speed = 0.07 + noise(seed * 3.7) * 0.07;
        const at = (clock * speed + noise(seed * 9.1) + k / count) % 1;
        const long = main ? 34 : 10 + noise(seed * 5.3) * 26;
        const size = main ? 9 : 3;
        const x = at * width * 1.15 - long;
        const stop = gate - 10 - long;
        if (passes) packet(x, y, long, size, colors.ok, 1);
        else if (x < stop) packet(x, y, long, size, main ? colors[kind] : colors.ink, main ? 1 : 0.55);
        else if (kind === "no") packet(stop + long - size * 1.6, y, size * 1.6, size * 1.6, colors.no, 1 - (x - stop) / (width * 0.2));
        else packet(stop, y, long, size, colors.hold, 1);
      }
    }
    // The gate post is broken only where a request may pass.
    context.fillStyle = colors.ink;
    let from = 0;
    for (const lane of lanes.filter((l) => l.kind === "ok").sort((a, b) => a.y - b.y)) {
      const gap = lane.main ? 12 : 4;
      if (lane.y - gap > from) context.fillRect(gate - 3, from, 6, lane.y - gap - from);
      from = Math.max(from, lane.y + gap);
    }
    context.fillRect(gate - 3, from, 6, height - from);
  }

  function tick(now) {
    frame = 0;
    clock += Math.min(now - last, 50) / 1000;
    last = now;
    draw();
    run();
  }
  function run() {
    if (!paused && visible && !frame) frame = requestAnimationFrame(tick);
  }
  function refresh() { measure(); draw(); run(); }
  function label() { toggle.textContent = paused ? "Play animation" : "Pause animation"; }

  toggle.hidden = false;
  label();
  toggle.addEventListener("click", () => { paused = !paused; last = performance.now(); label(); run(); });
  reduced.addEventListener("change", () => { paused = reduced.matches; label(); run(); });
  new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; last = performance.now(); run(); }).observe(panel);
  new ResizeObserver(refresh).observe(panel);
  addEventListener("themechange", refresh);
  document.fonts.ready.then(refresh);
})();
