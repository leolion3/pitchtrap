# Live Interactive Sandbox

Test every PitchTrap mechanism live against **[demo.pitchtrap.com](https://demo.pitchtrap.com)** — an isolated FastAPI instance running PitchTrap in production and continuously collecting real-world automated bot probes.

- Click **1. Scrape Decoy `.env`** → then **2. Replay Stolen Key** to watch live HMAC canary attribution trigger on a real `POST /api/v1/orders` endpoint.
- Click **3. Enter Infinite Maze** to see deterministic directories delivered through the slow drip tarpit.
- Click **4. Test Gzip Bomb Ratio** to run a browser-safe 4 MiB O(1)-RAM expansion benchmark (~1,000× ratio).
- Click **5. Read AI Directive** or **6. Legitimate API Call** to verify zero interference on clean traffic.

[Open full-screen console at demo.pitchtrap.com &rarr;](https://demo.pitchtrap.com){ target="_blank" rel="noopener" }

<div class="pt-demo-frame">
  <iframe
    src="https://demo.pitchtrap.com/?embed=1"
    title="PitchTrap Live Interactive Sandbox"
    loading="lazy"
    referrerpolicy="no-referrer"
  ></iframe>
</div>

!!! info "Privacy & Safety"
    All public telemetry shown in the live dashboard masks IP addresses to `/24` (`x.x.x.***`) and applies safe public caps (`64 MiB` max bomb stream, `12s` max drip duration).
