// Generates the three brag compositions from the data below: node build.mjs
import { mkdirSync, writeFileSync, copyFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const BRAG = process.env.BRAG_SKILL || join(process.env.HOME, ".claude/skills/brag");
const CW = 21.6; // JetBrains Mono advance at 36px (0.6em)
const END = 15.6; // terminal scene starts leaving
const music = (v) => `music/happy-beats-business-moves-vol-${v}-by-ende-dot-app.mp3`;

const F = (p = "") => [
  [`${p}.env: sensitive-file`, "bad"],
  [`${p}.env:1: uri-credentials: … (10 chars)`, "bad"],
  [`${p}src/config.rs:2: github-token: ghp_… (40 chars)`, "bad"],
];

// events: clear {t} (hide badge) | cmd {t, cmd, dur} | out {t, out, cls} | badge {t, badge, cls} | cap {t, cap} | hit {t}
const VIDEOS = [
  {
    dir: "1-pre-commit-hook",
    music: music(9),
    hook: ["One commit is all it takes", "to leak a key.", 1.2],
    events: [
      { t: 3.5, cmd: "git-secret-scanner --install-hook", dur: 1.0 },
      { t: 4.75, out: "installed .git/hooks/pre-commit", cls: "dim" },
      { t: 4.75, cap: "A pre-commit hook that scans what is staged." },
      { t: 7.2, cmd: 'git commit -m "add config"', dur: 0.9 },
      // beat-grid: findings at 8.44, 8.96, 9.50
      ...F().map(([out, cls], i) => ({ t: [8.44, 8.96, 9.5][i], out, cls })),
      // beat-locked: 10.54s
      { t: 10.54, out: "3 potential secret(s) found", cls: "ink" },
      { t: 10.54, badge: "exit 1 · commit blocked", cls: "bad" },
      { t: 10.54, hit: 1 },
      { t: 10.54, cap: "Caught before the commit. Redacted in the output." },
      // beat-locked: 12.65s
      { t: 13.0, cap: "Private keys, API keys, registry tokens, database URIs." },
    ],
  },
  {
    dir: "2-history",
    music: music(11),
    hook: ["You deleted the secret.", "Git kept it.", 1.6], // beat-locked: 1.60s
    events: [
      { t: 3.5, cmd: "git-secret-scanner", dur: 0.7 },
      { t: 4.75, badge: "exit 0 · clean", cls: "ok" },
      { t: 4.75, cap: "The working tree looks clean." },
      { t: 6.2, clear: 1 }, // the exit-0 badge must not sit over the history findings
      { t: 6.34, cap: "Now scan the history." },
      { t: 6.34, cmd: "git-secret-scanner --history", dur: 1.0 },
      // beat-grid: findings at 7.91, 8.44, 8.96
      ...F("336c504:").map(([out, cls], i) => ({ t: [7.91, 8.44, 8.96][i], out, cls })),
      // beat-locked: 9.50s
      { t: 9.5, out: "3 potential secret(s) found", cls: "ink" },
      { t: 9.5, badge: "exit 1 · 3 found", cls: "bad" },
      { t: 9.5, hit: 1 },
      { t: 9.5, cap: "Every line ever added, in every commit on every ref." },
      // beat-locked: 12.65s
      { t: 12.9, cap: "Rotate the secret. Rewriting history is not enough." },
    ],
  },
  {
    dir: "3-baseline-ci",
    music: music(12),
    hook: ["Old repo, old findings.", "Only flag what's new.", 1.2],
    events: [
      { t: 3.4, cmd: "git-secret-scanner --history --write-baseline", dur: 1.2 },
      ...F("336c504:").map(([out], i) => ({ t: 4.91 + i * 0.12, out, cls: "dim" })),
      { t: 5.5, out: "3 finding(s) recorded in .secret-scanner-baseline", cls: "ink" },
      { t: 5.5, cap: "A fingerprint of every current finding. Never the secret itself." },
      { t: 8.2, cmd: "git-secret-scanner --history", dur: 0.9 },
      // beat-locked: 9.29s
      { t: 9.29, badge: "exit 0 · nothing new", cls: "ok" },
      { t: 9.29, hit: 1 },
      { t: 9.29, cap: "Later scans report only new findings." },
      // beat-grid: 12.02s
      { t: 12.02, cmd: "git-secret-scanner --history --range origin/main..HEAD --format sarif", dur: 1.3 },
      { t: 12.55, cap: "JSON or SARIF, for CI and GitHub code scanning." },
    ],
  },
];

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");

function build(v) {
  const rows = [], badges = [], caps = [], audio = [], js = [];
  const sfx = new Set();
  let track = 11, key = 0;
  const addAudio = (t, file, vol) => {
    sfx.add(file);
    audio.push(`<audio id="a${track}" class="clip" data-start="${t.toFixed(2)}" data-duration="0.19" data-track-index="${track++}" data-volume="${vol}" src="assets/${file}"></audio>`);
  };
  const swap = (list, sel, i, t) => {
    if (i > 0) js.push(`tl.to("#${sel}${i - 1}", { opacity: 0, filter: "blur(6px)", duration: 0.18, ease: "power2.in" }, ${t - 0.2});`);
    js.push(`tl.fromTo("#${sel}${i}", { opacity: 0, filter: "blur(8px)" }, { opacity: 1, filter: "blur(0px)", duration: 0.25, ease: "power4.out" }, ${t});`);
  };
  const cmds = v.events.filter((e) => e.cmd);
  v.events.forEach((e) => {
    const i = rows.length;
    if (e.cmd) {
      const n = e.cmd.length, c = cmds.indexOf(e);
      const until = cmds[c + 1] ? cmds[c + 1].t : END + 1;
      rows.push(`<div class="row" id="r${i}"><span class="ps">$</span> <span class="cmd" id="c${i}">${esc(e.cmd)}</span><span class="cur" id="k${i}"></span></div>`);
      js.push(`tl.fromTo("#r${i}", { opacity: 0 }, { opacity: 1, duration: 0.05 }, ${e.t - 0.3});`);
      js.push(`tl.fromTo("#c${i}", { clipPath: "inset(0% 100% 0% 0%)" }, { clipPath: "inset(0% 0% 0% 0%)", duration: ${e.dur}, ease: "steps(${n})" }, ${e.t});`);
      js.push(`tl.fromTo("#k${i}", { x: 0 }, { x: ${(n * CW).toFixed(1)}, duration: ${e.dur}, ease: "steps(${n})" }, ${e.t});`);
      js.push(`tl.to("#k${i}", { opacity: 0, duration: 0.05 }, ${until - 0.3});`);
      const ticks = Math.min(10, Math.ceil(n / 3));
      for (let j = 0; j < ticks; j++)
        addAudio(e.t + (j / ticks) * e.dur, `sfx/keyboard/keypress-${String((key++ * 7) % 32 + 1).padStart(3, "0")}.wav`, 0.45);
    } else if (e.out) {
      rows.push(`<div class="row ${e.cls}" id="r${i}">${esc(e.out)}</div>`);
      js.push(`tl.fromTo("#r${i}", { opacity: 0 }, { opacity: 1, duration: 0.08 }, ${e.t});`);
    } else if (e.badge) {
      badges.push(`<div class="badge ${e.cls}" id="b${badges.length}" data-layout-allow-overlap>${esc(e.badge)}</div>`);
      swap(badges, "b", badges.length - 1, e.t);
    } else if (e.cap) {
      caps.push(`<div class="cap" id="p${caps.length}" data-layout-allow-overlap>${esc(e.cap)}</div>`);
      swap(caps, "p", caps.length - 1, e.t);
    } else if (e.clear) js.push(`tl.to("#b${badges.length - 1}", { opacity: 0, duration: 0.15 }, ${e.t});`);
    else if (e.hit) addAudio(e.t, "sfx/impact/impactSoft_medium_001.ogg", 0.7);
  });
  addAudio(16.05, "sfx/impact/impactBell_heavy_000.ogg", 0.45);

  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=1920, height=1080" />
    <script src="https://cdn.jsdelivr.net/npm/gsap@3.15.0/dist/gsap.min.js"></script>
    <style>
      :root { --ground: #0d1117; --panel: #161b22; --line: #30363d; --ink: #e6edf3; --dim: #9198a1; --bad: #ff7b72; --ok: #3fb950; --ps: #d29922; }
      * { margin: 0; padding: 0; box-sizing: border-box; }
      html, body { width: 1920px; height: 1080px; overflow: hidden; background: var(--ground); }
      #root { width: 100%; height: 100%; position: relative; color: var(--ink); font-family: Inter, sans-serif; }
      #bg { position: absolute; inset: 0; background: radial-gradient(ellipse at 50% 35%, #1b2330 0%, #0d1117 70%); }
      .scene { position: absolute; inset: 0; }
      #hook { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 20px; }
      .h { font-size: 116px; font-weight: 900; letter-spacing: -0.035em; opacity: 0; }
      #h2 { color: var(--bad); }
      #win { position: absolute; left: 120px; top: 110px; width: 1680px; height: 610px; background: var(--panel); border: 2px solid var(--line); border-radius: 22px; opacity: 0; box-shadow: 0 40px 120px rgba(0, 0, 0, 0.55); }
      #bar { height: 76px; border-bottom: 2px solid var(--line); display: flex; align-items: center; padding: 0 28px; gap: 14px; font: 400 28px "JetBrains Mono", monospace; color: var(--dim); position: relative; }
      .dot { width: 18px; height: 18px; border-radius: 50%; background: var(--line); }
      #ttl { margin-left: 18px; }
      .badge { position: absolute; right: 24px; top: 14px; height: 48px; line-height: 44px; padding: 0 22px; border-radius: 24px; border: 2px solid currentColor; font: 700 28px "JetBrains Mono", monospace; opacity: 0; background: var(--panel); }
      .bad { color: var(--bad); } .ok { color: var(--ok); } .dim { color: var(--dim); } .ink { color: var(--ink); }
      #body { padding: 34px 56px; font: 400 36px/58px "JetBrains Mono", monospace; }
      .row { white-space: pre; height: 58px; opacity: 0; position: relative; }
      .ps { color: var(--ps); font-weight: 700; }
      .cmd { display: inline-block; vertical-align: top; }
      .cur { position: absolute; left: 44px; top: 9px; width: 20px; height: 42px; background: var(--ink); }
      .cap { position: absolute; left: 200px; right: 200px; top: 770px; height: 200px; display: flex; align-items: center; justify-content: center; text-align: center; font-size: 54px; font-weight: 700; line-height: 1.25; letter-spacing: -0.02em; opacity: 0; }
      #outro { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 44px; }
      #o1 { font: 700 112px "JetBrains Mono", monospace; letter-spacing: -0.03em; opacity: 0; }
      #o2 { font-size: 46px; font-weight: 400; color: var(--ink); opacity: 0; }
      #o3 { font: 400 38px "JetBrains Mono", monospace; color: var(--ok); border: 2px solid var(--line); border-radius: 16px; padding: 18px 34px; background: var(--panel); opacity: 0; }
    </style>
  </head>
  <body>
    <div id="root" data-composition-id="main" data-start="0" data-duration="20" data-width="1920" data-height="1080">
      <div id="bg"></div>
      <div id="hook" class="scene clip" data-start="0" data-duration="3" data-track-index="1">
        <div class="h" id="h1">${esc(v.hook[0])}</div>
        <div class="h" id="h2">${esc(v.hook[1])}</div>
      </div>
      <div id="term" class="scene clip" data-start="2.9" data-duration="13.1" data-track-index="2">
        <div id="win">
          <div id="bar"><span class="dot"></span><span class="dot"></span><span class="dot"></span><span id="ttl">acme-api — zsh</span>
            ${badges.join("\n            ")}
          </div>
          <div id="body">
            ${rows.join("\n            ")}
          </div>
        </div>
        ${caps.join("\n        ")}
      </div>
      <div id="outro" class="scene clip" data-start="15.9" data-duration="4.1" data-track-index="3">
        <div id="o1">git-secret-scanner</div>
        <div id="o2">Finds secrets in a git repository before they are pushed.</div>
        <div id="o3">cargo install --path .</div>
      </div>
      <audio id="music" class="clip" data-start="0" data-duration="20" data-track-index="10" data-volume="0.3" data-fade-out="1.5" src="assets/${v.music}"></audio>
      ${audio.join("\n      ")}
    </div>
    <script>
      const tl = gsap.timeline({ paused: true });
      const inn = (id, t) => tl.fromTo(id, { opacity: 0, filter: "blur(10px)" }, { opacity: 1, filter: "blur(0px)", duration: 0.2, ease: "power4.out" }, t);
      inn("#h1", 0.25);
      inn("#h2", ${v.hook[2]});
      tl.to(".h", { opacity: 0, filter: "blur(8px)", duration: 0.2, ease: "power2.in" }, 2.7);
      tl.fromTo("#win", { opacity: 0, scale: 0.96 }, { opacity: 1, scale: 1, duration: 0.5, ease: "expo.out" }, 2.9);
      ${js.join("\n      ")}
      tl.to("#win", { opacity: 0, scale: 0.94, filter: "blur(10px)", duration: 0.3, ease: "power3.in" }, ${END});
      tl.to(".cap", { opacity: 0, duration: 0.2, ease: "power2.in" }, ${END});
      inn("#o1", 16.05);
      inn("#o2", 16.6);
      tl.fromTo("#o3", { opacity: 0, y: 16 }, { opacity: 1, y: 0, duration: 0.4, ease: "expo.out" }, 17.2);
      window.__timelines["main"] = tl;
      tl.seek(0);
    </script>
  </body>
</html>
`;
  const comp = join(HERE, v.dir, "composition");
  for (const f of [v.music, ...sfx]) {
    mkdirSync(dirname(join(comp, "assets", f)), { recursive: true });
    copyFileSync(join(BRAG, "assets", f), join(comp, "assets", f));
  }
  writeFileSync(join(comp, "index.html"), html);
  console.log("wrote", join(v.dir, "composition/index.html"));
}

VIDEOS.forEach(build);
