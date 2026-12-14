"use strict";
/* ---------- lab ---------- */
let labLoaded = false, lastDrillShown = null;
async function loadLab() {
  const d = await api("/api/scenarios");
  if (!d.lab) return;
  $("l-scn").innerHTML = d.groups.map((g) => `<optgroup label="${esc(g.group)}">${g.items.map((i) => `<option value="${i.key}">${esc(i.name)}</option>`).join("")}</optgroup>`).join("");
  $("l-mode").innerHTML = d.modes.map((m) => `<option value="${m}">${m}</option>`).join("");
  labLoaded = true;
}
function renderLab(s) {
  if (!s.source.lab) return;
  if (!labLoaded) loadLab().catch(err => toast(err.message));
  const sp = $("l-speed");
  if (document.activeElement !== sp) sp.value = String(s.speed);
  $("l-pause").textContent = s.paused ? "Resume" : "Pause";
  $("l-start").disabled = !!s.drill;
  $("l-end").disabled = !s.drill;
  let html = "";
  if (s.drill) {
    const d = s.drill;
    const when = d.starts_in > 0 ? `starts in ${d.starts_in} s` : `running for ${-d.starts_in} s`;
    html = d.hidden ? `<div class="drill"><b>Blind drill</b> ${when}. The scenario is hidden until you end it.</div>`
      : `<div class="drill"><b>${esc(d.name)}</b> (${esc(d.kind)}, ${esc(d.mode)}) ${when}.<br><span class="small">${esc(d.what_happens)}</span><br><span class="small muted">Caught by: ${esc(d.how_caught)}</span></div>`;
  } else if (s.drill_result) {
    const r = s.drill_result;
    html = `<div class="drill ${r.right ? "ok" : "bad"}"><b>It was: ${esc(r.name)}</b> (${esc(r.kind)}). The detector ${esc(r.verdict)}: <b>${r.right ? "right" : "wrong"}</b>.${r.false_alarms_before ? ` ${r.false_alarms_before} alarm(s) came before the drill started.` : ""}<br><span class="small">${esc(r.how_caught)}</span><br><span class="small muted">The plant has been reset for the next drill.</span></div>`;
  }
  if (html !== lastDrillShown) { $("l-drill").innerHTML = html; lastDrillShown = html; }
}
/* ---------- scripted demos ---------- */
let demos = null, lastDemoShown = null, lastCardsKey = null;
async function loadDemos() {
  demos = [];                                  // don't ask twice while the first request is out
  try { demos = (await api("/api/demos")).demos; } catch (err) { demos = null; }
}
function renderDemo(s) {
  $("demo").hidden = !s.source.lab;
  if (!s.source.lab) return;
  if (demos === null) { loadDemos(); return; }
  const active = s.demo ? s.demo.id : "";
  const cardsKey = demos.map((d) => d.id).join() + "|" + active;
  if (cardsKey !== lastCardsKey) {
    $("d-cards").innerHTML = demos.map((d, i) => `<button type="button" class="demo-card" data-demo="${esc(d.id)}" aria-pressed="${d.id === active}">
        <span class="n">Demo ${i + 1} · <span class="tag ${esc(d.kind)}">${esc(d.kind)}</span></span>
        <span class="ti">${esc(d.title)}</span><span class="story">${esc(d.story)}</span></button>`).join("");
    lastCardsKey = cardsKey;
  }
  // Only the text changes each second; the End button stays the same element, so a click never lands mid-redraw.
  let msg = "", watch = "", cls = "demo-now", running = false;
  const d = s.demo;
  if (d && s.drill) {
    running = true;
    msg = s.drill.starts_in > 0 ? `Normal running. <b>${esc(d.title)}</b> starts in <span class="num">${s.drill.starts_in}</span> s.`
                                : `<b>${esc(d.title)}</b> running for <span class="num">${-s.drill.starts_in}</span> s.`;
    watch = esc(d.watch);
  } else if (d && s.drill_result && s.drill_result.key === d.scenario) {
    const r = s.drill_result;
    cls += r.right ? " ok" : " bad";
    msg = `<b>${esc(d.title)}</b>: it was ${esc(r.name)} (${esc(r.kind)}). The detector ${esc(r.verdict)}: <b>${r.right ? "right" : "wrong"}</b>. The plant is healthy again.`;
  }
  const key = [msg, watch, cls].join("|");
  if (key === lastDemoShown) return;
  lastDemoShown = key;
  $("d-now").hidden = !msg;
  $("d-now").className = cls;
  $("d-msg").innerHTML = msg;
  $("d-watch").innerHTML = watch;
  $("d-end").hidden = !running;
}
$("d-cards").addEventListener("click", async (e) => {
  const card = e.target.closest("[data-demo]");
  if (!card) return;
  if (S && S.drill && !confirm("A drill is running. End it and start this demo?")) return;
  try { await api("/api/demo/start", {id: card.dataset.demo}); monitor(); $("training").close(); } catch (err) { toast(err.message); }
});
$("d-end").addEventListener("click", async () => {
  try { await api("/api/drill/end", {}); } catch (err) { toast(err.message); }
});

$("l-start").addEventListener("click", async () => {
  try {
    await api("/api/drill/start", {key: $("l-scn").value, mode: $("l-mode").value, lead: +$("l-lead").value || 30, hidden: $("l-hidden").checked}); monitor(); $("training").close();
  } catch (err) { toast(err.message); }
});
$("l-end").addEventListener("click", async () => { try { await api("/api/drill/end", {}); } catch (err) { toast(err.message); } });
$("l-speed").addEventListener("change", async () => { try { await api("/api/control", {action: "speed", speed: +$("l-speed").value}); } catch (err) { toast(err.message); } });
$("l-pause").addEventListener("click", async () => { try { await api("/api/control", {action: S && S.paused ? "resume" : "pause"}); } catch (err) { toast(err.message); } });
$("l-reset").addEventListener("click", async () => {
  if (!confirm("Reset the simulated plant to a healthy tank? The incident log is kept.")) return;
  try { await api("/api/control", {action: "reset"}); } catch (err) { toast(err.message); }
});
$("l-real").addEventListener("change", () => { showReal = $("l-real").checked; if (S) render(); });
