// Client-side liveness check for a long-lived connection.
// The relay pings every 15 s. If nothing arrives for `deadMs`, or the machine
// evidently slept (a `tickMs` timer fired far later than scheduled), the
// connection is assumed dead (e.g. a half-open TCP socket after sleep) and
// `onDead(reason)` is called so the caller can drop it and reconnect.
export function createWatchdog({ onDead, deadMs = 45_000, tickMs = 5_000, wakeGapMs = 20_000, now = Date.now } = {}) {
  let last = now();
  let lastTick = now();
  let armed = false;
  const timer = setInterval(() => {
    const t = now();
    const slept = t - lastTick > wakeGapMs;
    lastTick = t;
    if (!armed) return;
    if (slept) { armed = false; onDead('woke_from_sleep'); return; }
    if (t - last > deadMs) { armed = false; onDead('relay_silent'); }
  }, tickMs);
  timer.unref?.();
  return {
    arm() { armed = true; last = now(); lastTick = now(); }, // call when a connection opens
    disarm() { armed = false; },                              // call when it closes
    seen() { last = now(); },                                 // call on any traffic from the relay
    stop() { clearInterval(timer); },
  };
}
