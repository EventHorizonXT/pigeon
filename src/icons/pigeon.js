import { KR, at, circ, f, go, mountIcon, rp, rr, runtime } from "./kubai/engine.js";

const OL = 'class="ol" data-t="stroke:#5393FF"';
const accent = "#D97757";
runtime.palette = { colors: {} };

// A pigeon peeks out of its envelope and cocks its head.
const pigeon = {
  name: '密鸽',
  svg(u) {
    const back = rr(4, 14.6, 23, 9.4, KR);
    const pocket = 'M4 15.5Q4 12.6 6.5 14.15L14.2 18.9Q15.5 19.7 16.8 18.9L24.5 14.15Q27 12.6 27 15.5V21.8Q27 24 24.8 24H6.2Q4 24 4 21.8Z';
    const fold = 'M4.56 23.46L12.1 18.8Q12.92 18.28 13.8 18.66L14.2 18.9Q15.5 19.7 16.8 18.9L17.2 18.66Q18.08 18.28 18.9 18.8L26.44 23.46Q25.9 24 24.8 24H6.2Q5.1 24 4.56 23.46Z';
    return `
      <g filter="${u.sh}"><path fill="${u.loS}" d="${back}"/></g>
      <path data-n="bird" class="plumage" fill="var(--pigeon-plumage, #fff)"/>
      <path data-n="edge" ${OL}/>
      <g data-n="face">
        <path d="${circ(10.5, 8.9, 1.45) + circ(20.5, 8.9, 1.45)}" data-t="fill:#005050"/>
        <path d="${rp([[13.2, 11.25], [15.5, 10.05], [17.8, 11.25], [15.5, 13.65]], .85)}" data-t="fill:#5393FF"/>
      </g>
      <g filter="${u.hi}"><path d="${pocket}" fill="${u.loS}"/></g>
      <path d="${pocket}" ${OL}/>
      <path d="${fold}" fill="${u.upS}"/>
      <path d="${fold}" ${OL} stroke-linejoin="round"/>
      ${['', 'translate(31 0) scale(-1 1)'].map(t => {
        const wing = 'M4 14.9C4 13.4 5.4 12.6 7.2 13.6C8.8 14.5 9 16 8.1 17C7.2 18 5.8 17.6 4.9 16.6Q4 15.7 4 14.9Z';
        return `<g transform="${t}"><path d="${wing}" class="plumage" fill="var(--pigeon-plumage, #fff)"/><path d="${wing}" ${OL}/></g>`;
      }).join('')}`;
  },
  target(hover) {
    return { rise: hover ? 2.3 : 0, tilt: hover ? -16 : 3 };
  },
  draw({rise, tilt}, E) {
    const y = 10.4 - rise;
    const d = `M6.1 20V${f(y)}a9.4 9.4 0 0 1 18.8 0V20Z`;
    at(E.bird, {d});
    at(E.edge, {d});
    at(E.face, {transform: `translate(0 ${f(-rise)}) rotate(${f(tilt)} 15.5 10.4)`});
  }
};

// A unique key per mount keeps SVG masks and gradients local to each instance.
export function mountPigeon(host, id) {
  const key = "pigeon-" + id.replace(/:/g, "");
  runtime.palette.colors[key] = accent;
  const inst = mountIcon(pigeon, key, host);
  const media = window.matchMedia?.("(prefers-reduced-motion: reduce)");
  function enter(event) {
    if (event.pointerType === "touch" || media?.matches) return;
    inst.hover = 1;
    go(inst);
  }
  function leave() {
    if (!inst.hover) return;
    inst.hover = 0;
    go(inst);
  }
  host.addEventListener("pointerenter", enter);
  host.addEventListener("pointerleave", leave);
  media?.addEventListener?.("change", leave);
  return () => {
    host.removeEventListener("pointerenter", enter);
    host.removeEventListener("pointerleave", leave);
    media?.removeEventListener?.("change", leave);
    if (inst.raf) cancelAnimationFrame(inst.raf);
    delete runtime.palette.colors[key];
    host.replaceChildren();
  };
}
