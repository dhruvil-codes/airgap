import { useEffect, useState } from "react";
import { DitherGradient, type Rgb } from "@/components/dither-kit";
import { cx } from "../lib";

const PH_BADGE_HREF =
  "https://www.producthunt.com/products/airgap-2?embed=true&utm_source=badge-featured&utm_medium=badge&utm_campaign=badge-airgap-2";
const PH_BADGE_SRC = "https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1331623&theme=light&t=1796037867740";
export const PH_LAUNCH_AT = Date.parse("2026-12-01T08:01:00Z");
// index.html reads this key before first paint to hide the prerendered shell, so keep the two in sync.
export const PH_DISMISS_KEY = "airgap:ph-launch-banner:dismissed";

const ORANGE: Rgb = [255, 97, 84];

const PRE_QUIPS = [
  "warming up the microVMs",
  "npm i -g hype",
  "sharpening the ▲ key",
  "rehearsing in a sandbox first",
  "zero host machines harmed",
];
const LIVE_QUIPS = [
  "support open-source agent security",
  "sudo upvote airgap",
  "npx upvote --yes",
  'git commit -m "▲"',
  "smash ▲ like a failing test",
  "rm -rf doubts && upvote",
  "the one click that's safe on your host",
];
const QUIP_MS = 3600;

const pad = (n: number) => String(n).padStart(2, "0");

function split(ms: number) {
  const total = Math.max(0, Math.floor(ms / 1000));
  return {
    d: Math.floor(total / 86400),
    h: Math.floor((total % 86400) / 3600),
    m: Math.floor((total % 3600) / 60),
    s: total % 60,
  };
}

function Tile({ value, unit }: { value: number; unit: string }) {
  return (
    <span className="ph-tile">
      <DitherGradient from={ORANGE} direction="up" cell={2} opacity={0.45} />
      {/* Keyed by value so each change replays the dither-in. */}
      <b key={value}>{pad(value)}</b>
      <i>{unit}</i>
    </span>
  );
}

function Countdown({ d, h, m, s }: { d: number; h: number; m: number; s?: number }) {
  const parts: [number, string][] = [...(d > 0 ? [[d, "D"] as [number, string]] : []), [h, "H"], [m, "M"]];
  if (s !== undefined) parts.push([s, "S"]);
  return (
    <span className="ph-count" aria-hidden="true">
      {parts.map(([v, u], i) => (
        <span key={u} className="ph-count-part">
          {i > 0 && <span className="ph-colon">:</span>}
          <Tile value={v} unit={u} />
        </span>
      ))}
    </span>
  );
}

function useReducedMotion() {
  const [reduce, setReduce] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const on = () => setReduce(mq.matches);
    on();
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return reduce;
}

export function LaunchBanner() {
  // null until mounted: the server and the first client render share the same static shell, so hydration matches.
  const [now, setNow] = useState<number | null>(null);
  const [dismissed, setDismissed] = useState(false);
  const [quip, setQuip] = useState(0);
  const reduce = useReducedMotion();

  useEffect(() => {
    try {
      if (localStorage.getItem(PH_DISMISS_KEY) === "1") {
        setDismissed(true);
        return;
      }
    } catch {
      // Storage can be blocked (private mode, strict cookie settings); show the banner anyway.
    }
    setNow(Date.now());
    if (Date.now() >= PH_LAUNCH_AT) return;

    let interval: ReturnType<typeof setInterval> | undefined;
    const tick = () => {
      const t = Date.now();
      setNow(t);
      if (t >= PH_LAUNCH_AT && interval) clearInterval(interval);
    };
    // Start ticking just after a wall-clock second boundary so timer jitter never skips or repeats a digit.
    const align = setTimeout(() => {
      tick();
      interval = setInterval(tick, 1000);
    }, 1000 - (Date.now() % 1000) + 30);
    return () => {
      clearTimeout(align);
      if (interval) clearInterval(interval);
    };
  }, []);

  const mounted = now !== null;
  const live = mounted && now >= PH_LAUNCH_AT;

  useEffect(() => {
    setQuip(0);
    if (!mounted || dismissed || reduce) return;
    const id = setInterval(() => setQuip((q) => q + 1), QUIP_MS);
    return () => clearInterval(id);
  }, [mounted, live, dismissed, reduce]);

  const dismiss = () => {
    try {
      localStorage.setItem(PH_DISMISS_KEY, "1");
    } catch {
      // Not persisted; it still hides for this page view.
    }
    document.documentElement.setAttribute("data-ph-dismissed", "");
    setDismissed(true);
  };

  if (dismissed) return null;

  const t = split(mounted ? PH_LAUNCH_AT - now : 0);
  const quips = live ? LIVE_QUIPS : PRE_QUIPS;
  const line = quips[quip % quips.length];

  return (
    <div className={cx("ph-banner", mounted && "is-mounted", live && "is-live")} role="region" aria-label="Product Hunt launch">
      <DitherGradient from={ORANGE} direction="right" cell={2} opacity={0.26} className="ph-wash ph-wash--l" />
      <DitherGradient from={ORANGE} direction="left" cell={2} opacity={0.26} className="ph-wash ph-wash--r" />
      <div className="ph-inner">
        <div className="ph-live">
          {mounted && (
            <>
              <span className="sr-only" aria-live="polite">
                {live ? "airgap is now live on Product Hunt" : ""}
              </span>
              {live && (
                <span className="ph-badge">
                  <span className="ph-br">[</span>
                  <span className="ph-dot" aria-hidden="true" />
                  <span aria-hidden="true">▲</span> Live on Product Hunt
                  <span className="ph-br">]</span>
                </span>
              )}

              <div className="ph-msg">
                {live ? (
                  <span className="ph-lead">
                    airgap is officially live on <em>Product Hunt</em>!
                  </span>
                ) : (
                  <>
                    <span className="ph-lead">
                      Launching on <em>Product Hunt</em> in
                    </span>
                    <Countdown {...t} />
                    <span className="sr-only">Dec 1, 2026 at 12:01 AM PST</span>
                  </>
                )}
                <span className="ph-quip" aria-hidden="true">
                  <span className="ph-quip-pre">{live ? ">" : "//"}</span>
                  <span key={`${live}-${quip}`} className="ph-quip-text">
                    {line}
                  </span>
                  {live && <span className="ph-caret" />}
                </span>
              </div>

              <div className="ph-compact">
                <span className="ph-br">[</span>
                {live ? (
                  <>
                    <span className="ph-dot" aria-hidden="true" /> Live on PH
                  </>
                ) : (
                  <>
                    <span aria-hidden="true">⏰</span> Launch in <Countdown d={t.d} h={t.h} m={t.m} />
                  </>
                )}
                <span className="ph-br">]</span>
              </div>
            </>
          )}
        </div>

        <a className="ph-ph" href={PH_BADGE_HREF} target="_blank" rel="noopener noreferrer">
          <img alt="airgap - Run your coding agent in disposable microVMs | Product Hunt" width="250" height="54" src={PH_BADGE_SRC} />
        </a>

        <button type="button" className="ph-close" onClick={dismiss} aria-label="Dismiss Product Hunt banner">
          [x]
        </button>
      </div>
    </div>
  );
}
