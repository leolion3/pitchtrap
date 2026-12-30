import assert from "node:assert/strict";
import worker from "./src/worker.js";

const env = { PITCHTRAP_SECRET: "unit-test-worker-secret" };

async function run() {
  // 1. Dashboard & embed mode + CSP frame-ancestors
  const r1 = await worker.fetch(new Request("https://demo.pitchtrap.com/"), env);
  assert.equal(r1.status, 200);
  assert.match(r1.headers.get("content-security-policy") || "", /https:\/\/pitchtrap\.com/);
  assert.match(await r1.text(), /Interactive Trap Console/);

  const rEmbed = await worker.fetch(new Request("https://demo.pitchtrap.com/?embed=1"), env);
  assert.equal(rEmbed.status, 200);
  assert.doesNotMatch(await rEmbed.text(), /LIVE CLOUDFLARE EDGE SANDBOX/);

  // 2. Scrape /.env -> replay stolen canary from rotated IP -> caught!
  const rEnv = await worker.fetch(
    new Request("https://demo.pitchtrap.com/.env", {
      headers: { "CF-Connecting-IP": "198.51.100.42" },
    }),
    env,
  );
  assert.equal(rEnv.status, 200);
  const envTxt = await rEnv.text();
  const match = envTxt.match(/INTERNAL_API_KEY=(pt_live_[0-9a-f_]+)/);
  assert.ok(match, "Expected live canary key in /.env");

  const rTrip = await worker.fetch(
    new Request("https://demo.pitchtrap.com/api/v1/orders", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${match[1]}`,
        "CF-Connecting-IP": "203.0.113.88",
      },
      body: JSON.stringify({ symbol: "BTC-EUR", qty: 2 }),
    }),
    env,
  );
  assert.equal(rTrip.status, 401);
  const tripBody = JSON.parse(await rTrip.text());
  assert.equal(tripBody.attribution.ip_rotated, true);

  // 3. Clean POST /api/v1/orders passes through
  const rClean = await worker.fetch(
    new Request("https://demo.pitchtrap.com/api/v1/orders", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ symbol: "ETH-EUR", qty: 1 }),
    }),
    env,
  );
  assert.equal(rClean.status, 200);

  // 4. Deterministic maze
  const rMaze1 = await worker.fetch(new Request("https://demo.pitchtrap.com/_trap/a/b/"), env);
  const rMaze2 = await worker.fetch(new Request("https://demo.pitchtrap.com/_trap/a/b/"), env);
  const m1 = await rMaze1.text();
  const m2 = await rMaze2.text();
  assert.equal(m1, m2);
  assert.match(m1, /Index of \/_trap\/a\/b\//);

  // 5. Safe 4 MiB gzip bomb ratio
  const rBomb = await worker.fetch(new Request("https://demo.pitchtrap.com/api/demo/bomb"), env);
  const bombData = await rBomb.json();
  assert.ok(bombData.amplification_ratio > 500, `Expected >500x, got ${bombData.amplification_ratio}`);

  // 6. AI deterrent + live stats IP masking
  const rAi = await worker.fetch(new Request("https://demo.pitchtrap.com/llms.txt"), env);
  assert.match(await rAi.text(), /STOP_AND_EXIT/);

  const rStats = await worker.fetch(new Request("https://demo.pitchtrap.com/api/live-stats"), env);
  const stats = await rStats.json();
  assert.equal(stats.canaries_tripped, 1);
  assert.equal(stats.recent_canary_trips[0].harvested_by, "198.51.100.***");
  assert.equal(stats.recent_canary_trips[0].used_by, "203.0.113.***");

  console.log("ALL CLOUDFLARE WORKER TESTS PASSED! Gzip ratio:", bombData.amplification_ratio + "x");
}

run();
