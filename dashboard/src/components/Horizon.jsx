import { memo, useEffect, useRef } from "react";

const tau = Math.PI * 2;
const clamp = x => Math.min(1, Math.max(0, x));
const falloff = x => 1 / (1 + x * x);

function geometry(w, h, small) {
  const cx = w * (small ? .695 : w < 820 ? .79 : w < 990 ? .765 : .745);
  const cy = small ? Math.min(222, h * .532) : h * .524;
  const radius = small ? Math.min(w * .162, 79) : Math.min(w * .129, h * .171);
  // Dust drifts in from every direction, with no single source.
  const outer = 2.55;
  const arc = r => 1.45 * Math.log(r);
  return { cx, cy, radius, outer, arc };
}

function randomStream() {
  let seed = 80371;
  return () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 4294967296);
}

// Keep the star field dark. Only the thin rim carries a luminous accent.
function paint(canvas, g) {
  const { width: w, height: h } = canvas;
  const { cx, cy, radius } = g;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const rand = randomStream();
  const image = ctx.createImageData(w, h);
  for (let j = 0, p = 0; j < h; j++) {
    const y = (j - cy) / radius;
    for (let i = 0; i < w; i++, p += 4) {
      const x = (i - cx) / radius, r = Math.sqrt(x*x + y*y);
      image.data[p + 3] = 255;
      if (r <= 1) continue;
      const incidence = .5 + .5 * Math.cos(Math.atan2(y, x) - 2.65);
      const rim = r - 1.012;
      const width = Math.max(.005, .83 / radius);
      const edge = falloff(rim / width) * (.67 + 1.35 * incidence);
      const halo = (.22 + .78 * incidence) * (.76 * falloff(rim * 27) + .27 * falloff(rim * 6));
      const dust = rand() * 5.25 * Math.min(1, r-1);
      const sparkle = rand() > .9993 && r > 1.035 ? rand() ** 2 : 0;
      const shadow = clamp((r - 1) * 10);
      image.data[p] = 11 * shadow + 177 * halo + 245 * edge + dust + 186 * sparkle;
      image.data[p + 1] = 6 * shadow + 34 * halo + 85 * edge ** 1.35 + dust * .47 + 149 * sparkle;
      image.data[p + 2] = 10 * shadow + 14 * halo + 62 * edge ** 1.38 + dust * .62 + 140 * sparkle;
    }
  }
  ctx.putImageData(image, 0, 0);
  // Quiet vertical points curve toward the silhouette.
  const step = Math.max(52, w / 15);
  for (let i = step * .5; i < w; i += step) {
    for (let j = 0; j < h; j += Math.max(7, step * .088)) {
      const x = i - cx, y = j - cy, d = Math.hypot(x, y) / radius;
      if (d < 1.035) continue;
      const k = 1 + .108 / (d * d);
      const intensity = Math.sin(Math.PI * j / h) * (.06 + .15 * rand());
      ctx.fillStyle = "rgba(248,136,107," + intensity + ")";
      ctx.beginPath();
      ctx.arc(cx + k * x, cy + k * y, .96 * w / 1260 + .45, 0, tau);
      ctx.fill();
    }
  }
}

function particles(canvas, g) {
  const ctx = canvas.getContext("2d");
  if (!ctx) return () => {};
  const { cx, cy, radius, outer, arc } = g;
  const rand = randomStream();
  const points = Array.from({length: 155}, () => ({
    phase: rand(), speed: .049 + rand() * .048, size: .42 + rand() * 1.35,
    angle: rand() * tau, strength: .10 + rand() * .50,
  }));
  const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let last = -100, frame;
  const draw = now => {
    if (!motion.matches) frame = requestAnimationFrame(draw);
    if (now - last < 42) return;
    last = now;
    ctx.clearRect(0,0,canvas.width,canvas.height);
    for (const point of points) {
      const t = (point.phase + now / 1000 * point.speed) % 1;
      const r = 1 + (outer - 1) * (1 - t) ** .74;
      const a = arc(r) + point.angle;
      const tail = r + (.004 + .009 * t) * point.size;
      const b = arc(tail) + point.angle;
      const alpha = .78 * point.strength * clamp((r-1)*6) * clamp(t*12);
      ctx.beginPath();
      ctx.moveTo(cx + tail * radius * Math.cos(b), cy + tail * radius * Math.sin(b));
      ctx.lineTo(cx + r * radius * Math.cos(a), cy + r * radius * Math.sin(a));
      ctx.strokeStyle = "rgba(255,206,176," + alpha + ")";
      ctx.lineWidth = point.size;
      ctx.stroke();
    }
  };
  const redraw = () => { cancelAnimationFrame(frame); last = -100; draw(0); };
  redraw();
  motion.addEventListener("change", redraw);
  return () => { cancelAnimationFrame(frame); motion.removeEventListener("change", redraw); };
}

export default memo(function Horizon() {
  const box = useRef(null);
  useEffect(() => {
    const scene = box.current;
    const [sky, sparks] = scene.children;
    let stop, timer;
    const resize = () => {
      const { clientWidth: width, clientHeight: height } = scene;
      if (!width || !height) return;
      const ratio = Math.min(window.devicePixelRatio || 1, 1.4, 1550 / width, 1100 / height);
      const w = Math.round(width * ratio), h = Math.round(height * ratio);
      if (sky.width === w && sky.height === h) return;
      stop?.();
      sky.width = sparks.width = w;
      sky.height = sparks.height = h;
      const g = geometry(width,height,window.innerWidth <= 850);
      const scaled = { ...g };
      for (const key of ["cx","cy","radius"]) scaled[key] *= ratio;
      paint(sky,scaled);
      stop = particles(sparks,scaled);
    };
    const observer = new ResizeObserver(() => {
      clearTimeout(timer);
      timer = setTimeout(resize, 95);
    });
    observer.observe(scene);
    resize();
    return () => { observer.disconnect(); clearTimeout(timer); stop?.(); };
  }, []);
  return <div className="rt-scene" ref={box} aria-hidden="true"><canvas/><canvas/></div>;
});
