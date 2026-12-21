// Runs the workspace's tests like `cargo test --workspace --locked`, but with
// the test programs side by side instead of one after another. Many of them
// spend their time waiting on real timers (a device going offline, a
// reconnect), so this cuts the check script's longest step several times.
//
// Usage: node scripts/run-tests.mjs [--jobs N]
// Each program runs in its package's folder with CARGO_MANIFEST_DIR set, as
// under `cargo test`. Doc tests run through `cargo test --doc`. The output of
// a program that fails is printed in full.
import { spawn } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { dirname, join } from "node:path";

const args = process.argv.slice(2);
const jobsArg = args.indexOf("--jobs");
const jobs =
  jobsArg >= 0 ? Number(args[jobsArg + 1]) : Math.max(2, Math.min(8, availableParallelism()));

function run(cmd, argv, opts = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    const child = spawn(cmd, argv, { stdio: ["ignore", "pipe", "pipe"], ...opts });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (opts.passStderr ? process.stderr.write(d) : (out += d)));
    child.on("error", (e) => resolve({ code: 1, out: `${out}\n${e}`, secs: 0 }));
    child.on("close", (code) => resolve({ code, out, secs: (Date.now() - started) / 1000 }));
  });
}

// 1. Build every test program once; cargo prints where each one is.
const build = await run(
  "cargo",
  ["test", "--workspace", "--locked", "--no-run", "--message-format=json-render-diagnostics"],
  { passStderr: true },
);
if (build.code !== 0) {
  process.exit(build.code ?? 1);
}
const programs = [];
for (const line of build.out.split("\n")) {
  if (!line.startsWith("{")) continue;
  const m = JSON.parse(line);
  if (m.reason === "compiler-artifact" && m.executable && m.profile?.test) {
    const pkg = m.package_id.match(/[#/]([^/#@]+)@/)?.[1] ?? m.target.name;
    const label = m.target.kind.includes("lib") || m.target.kind.includes("bin")
      ? `${pkg} (${m.target.kind[0]} ${m.target.name})`
      : `${pkg} ${m.target.name}`;
    programs.push({ label, exe: m.executable, dir: dirname(m.manifest_path) });
  }
}

// 2. Run them, `jobs` at a time, plus the doc tests; the slowest of the last
// run start first, so a long one does not start last.
const timesFile = join(dirname(build.out.match(/"executable":"([^"]+)"/)?.[1] ?? "target/x"), "..", "test-times.json");
const lastTimes = existsSync(timesFile) ? JSON.parse(readFileSync(timesFile, "utf8")) : {};
programs.sort((a, b) => (lastTimes[b.label] ?? 0) - (lastTimes[a.label] ?? 0));
const tasks = programs.map((p) => () =>
  run(p.exe, [], { cwd: p.dir, env: { ...process.env, CARGO_MANIFEST_DIR: p.dir } }).then((r) => ({
    ...r,
    label: p.label,
  })),
);
tasks.push(() =>
  run("cargo", ["test", "--workspace", "--locked", "--doc", "--quiet"]).then((r) => ({
    ...r,
    label: "doc tests",
  })),
);

const results = [];
let next = 0;
async function worker() {
  while (next < tasks.length) {
    const r = await tasks[next++]();
    results.push(r);
    if (r.code !== 0) {
      process.stdout.write(`\n---- ${r.label} FAILED ----\n${r.out}\n`);
    }
  }
}
await Promise.all(Array.from({ length: jobs }, worker));

try {
  writeFileSync(timesFile, JSON.stringify(Object.fromEntries(results.map((r) => [r.label, r.secs]))));
} catch {
  // Only an ordering hint.
}
const failed = results.filter((r) => r.code !== 0);
const slowest = [...results].sort((a, b) => b.secs - a.secs).slice(0, 5);
console.log(
  `${results.length} test programs, ${jobs} at a time; slowest: ` +
    slowest.map((r) => `${r.label} ${r.secs.toFixed(1)}s`).join(", "),
);
if (failed.length) {
  console.log(`FAILED: ${failed.map((r) => r.label).join(", ")}`);
  process.exit(1);
}
console.log("all tests passed");
