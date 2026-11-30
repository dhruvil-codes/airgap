// Ported from dither-kit by ripgrim (https://github.com/Boring-Software-Inc/dither-kit), registry/dither-kit/pixel.ts
// and gradient.tsx. Tailwind classes are replaced with .dk-* rules in site.css, and colours are plain rgb tuples so
// washes can use the site's own accents instead of the kit palette.
import { useEffect, useRef } from "react";

export type Rgb = [number, number, number];
export type DitherBloom = "off" | "low" | "high" | "aura";
export type GradientDirection = "up" | "down" | "left" | "right";

// 4x4 ordered (Bayer) matrix, normalized to 0-1 thresholds.
export const BAYER4 = [
  [0, 8, 2, 10],
  [12, 4, 14, 6],
  [3, 11, 1, 9],
  [15, 7, 13, 5],
].map((row) => row.map((v) => (v + 0.5) / 16));

const rgba = ([r, g, b]: Rgb, a = 1) => `rgba(${r},${g},${b},${a})`;

const BLOOM_PRESET: Record<Exclude<DitherBloom, "off">, { blur: number; brightness: number; opacity: number; saturate: number }> = {
  low: { blur: 3, brightness: 1.35, opacity: 0.7, saturate: 1.4 },
  high: { blur: 5, brightness: 1.5, opacity: 0.78, saturate: 1.5 },
  aura: { blur: 15, brightness: 2.9, opacity: 0.1, saturate: 3 },
};

function bloomStyle(bloom: DitherBloom) {
  if (bloom === "off") return null;
  const c = BLOOM_PRESET[bloom];
  return {
    filter: `blur(${c.blur}px) brightness(${c.brightness}) saturate(${c.saturate})`,
    opacity: c.opacity,
    mixBlendMode: "plus-lighter" as const,
    imageRendering: "auto" as const,
  };
}

// A background wash never needs more cells than this.
const MAX_COLS = 960;
const MAX_ROWS = 600;

type PaintSpec = { from: Rgb; to: Rgb | "transparent"; direction: GradientDirection; cell: number; opacity: number };

function paintGradient(canvas: HTMLCanvasElement, bloomCanvas: HTMLCanvasElement | null, width: number, height: number, spec: PaintSpec) {
  const ctx = canvas.getContext("2d");
  if (!ctx || width <= 0 || height <= 0) return;
  const cols = Math.min(MAX_COLS, Math.max(4, Math.round(width / spec.cell)));
  const rows = Math.min(MAX_ROWS, Math.max(4, Math.round(height / spec.cell)));
  canvas.width = cols;
  canvas.height = rows;
  const toFill = spec.to === "transparent" ? null : spec.to;
  const o = spec.opacity;

  for (let y = 0; y < rows; y++) {
    for (let x = 0; x < cols; x++) {
      // t runs 0 at the `from` edge to 1 at the `to` edge.
      const t =
        spec.direction === "up"
          ? 1 - (y + 0.5) / rows
          : spec.direction === "down"
            ? (y + 0.5) / rows
            : spec.direction === "left"
              ? 1 - (x + 0.5) / cols
              : (x + 0.5) / cols;
      const density = 1 - t;
      const lit = density > BAYER4[y & 3][x & 3];
      if (toFill) {
        ctx.fillStyle = rgba(lit ? spec.from : toFill, o);
        ctx.fillRect(x, y, 1, 1);
      } else {
        // Off cells keep a faint tint that also fades, so the falloff reads smooth.
        const alpha = (lit ? 0.35 + 0.65 * density : 0.12 * density) * o;
        if (alpha <= 0.004) continue;
        ctx.fillStyle = rgba(spec.from, alpha);
        ctx.fillRect(x, y, 1, 1);
      }
    }
  }

  const bloomCtx = bloomCanvas?.getContext("2d") ?? null;
  if (bloomCanvas && bloomCtx) {
    bloomCanvas.width = cols;
    bloomCanvas.height = rows;
    bloomCtx.drawImage(canvas, 0, 0);
  }
}

/** Ordered-dither wash that fills its nearest positioned ancestor. Static: one paint per prop or size change. */
export function DitherGradient({
  from,
  to = "transparent",
  direction = "up",
  cell = 3,
  opacity = 1,
  bloom = "off",
  className,
}: {
  from: Rgb;
  to?: Rgb | "transparent";
  direction?: GradientDirection;
  cell?: number;
  opacity?: number;
  bloom?: DitherBloom;
  className?: string;
}) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const bloomRef = useRef<HTMLCanvasElement>(null);
  const fromKey = from.join(",");
  const toKey = to === "transparent" ? to : to.join(",");

  useEffect(() => {
    const wrap = wrapRef.current;
    const canvas = canvasRef.current;
    if (!wrap || !canvas) return;
    const spec: PaintSpec = { from, to, direction, cell, opacity };
    const paint = () => {
      const box = wrap.getBoundingClientRect();
      paintGradient(canvas, bloomRef.current, box.width, box.height, spec);
    };
    paint();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(paint);
    ro.observe(wrap);
    return () => ro.disconnect();
    // from/to are compared by value through their keys.
  }, [fromKey, toKey, direction, cell, opacity, bloom]);

  const glow = bloomStyle(bloom);
  return (
    <div ref={wrapRef} aria-hidden="true" className={className ? `dk-wash ${className}` : "dk-wash"}>
      <canvas ref={canvasRef} className="dk-canvas" />
      {glow && <canvas ref={bloomRef} className="dk-canvas" style={glow} />}
    </div>
  );
}
