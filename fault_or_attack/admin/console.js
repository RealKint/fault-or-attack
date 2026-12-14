"use strict";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const store = {
  get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage off: fine */ } },
};
$("who").value = store.get("foa-who") || "";
$("who").addEventListener("input", () => store.set("foa-who", $("who").value.trim()));
$("sound").checked = store.get("foa-sound") === "1";
$("sound").addEventListener("change", () => { store.set("foa-sound", $("sound").checked ? "1" : "0"); if ($("sound").checked) beep(660, .08); });

function toast(msg) {
  const t = $("toast");
  (document.querySelector("dialog[open]") || document.body).appendChild(t);
  t.textContent = msg; t.style.display = "block";
  clearTimeout(toast.h); toast.h = setTimeout(() => (t.style.display = "none"), 4500);
}

const recordingBase = location.pathname.match(/^\/records\/[0-9a-f]{32}(?=\/)/)?.[0] || "";
function apiUrl(path, tag=S?.profile?.tag) {
  return recordingBase+(tag && path!=="/api/site" ? "/api/equipment/"+encodeURIComponent(tag)+path.slice(4) : path);
}
async function api(path, body, tag) {
  const opt = body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)};
  if (body === undefined) opt.signal = AbortSignal.timeout(4500);
  const r = await fetch(apiUrl(path,tag), opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}

let audio = null;
function beep(freq = 880, dur = .25) {
  try {
    audio = audio || new (window.AudioContext || window.webkitAudioContext)();
    const o = audio.createOscillator(), g = audio.createGain();
    o.frequency.value = freq; o.connect(g); g.connect(audio.destination);
    g.gain.setValueAtTime(.12, audio.currentTime); g.gain.exponentialRampToValueAtTime(.001, audio.currentTime + dur);
    o.start(); o.stop(audio.currentTime + dur);
  } catch (e) { /* no audio: the banner still shows it */ }
}


let S = null, review = null, incidents = [], queue = [], chart = [], trend = [], outcomes = [];
let filter = "all", active = "", selection = null, showReal = false, offline = false;
let generation = 0, queueVersion = "", session = "", previousTick = 0, tickChanged = Date.now();
const drafts = new Map(), positions = new Map(), checkKinds = new Map();
const draftKey = () => session + "/" + active;
function updateReviewUrl(id="") {
  const search=S?.profile ? "?asset="+encodeURIComponent(S.profile.tag) : "";
  history.replaceState(null,"",location.pathname+search+(id?"#"+id:""));
}
const set = (id,value) => { $(id).textContent = value; };
const html = (id,value) => {
  const el = $(id);
  if (el._last !== value) { el.innerHTML = value; el._last = value; }
};
const pad = x => String(x).padStart(2,"0");
const seconds = t => t == null ? "—" : t + " s";
const runName = n => "Run " + pad(n);
const source = () => S.source.lab ? "Simulation" : "CSV replay";
const evidenceOnly = () => S?.profile?.mode==="evidence";
function sourceTime(stamp) {
  if (!stamp) return "";
  const raw=stamp.replace("T"," ");
  return raw.endsWith("Z") ? raw.slice(0,-1)+" UTC" :
    /[+-]\d\d:\d\d$/.test(raw) ? raw.slice(0,-6)+" "+raw.slice(-6) : raw+" · offset unknown";
}
const fmt = x => x == null ? "—" : x.toFixed(2) + "%";
const nice = {
  "Command injection":"Outside write recorded",
  "Check motor feedback timing":"Command and feedback need verification",
  "Pump failure":"Possible pump failure",
  "Unauthorised pump control":"Unexpected motor response",
  "Disguised attack":"Equipment change after a network event",
  "Unexplained alarm":"Alarm · cause unresolved"
};
function titleFor(label, title) {
  if (label === "SOURCE" || label==="REFERENCE") return title;
  if (Object.hasOwn(nice, title)) return nice[title];
  return (["ATTACK","PHYSICAL"].includes(label) ? "Suspected · " : "") + title;
}
function describe(v) { return titleFor(v.label,v.culprit); }
function currentSource() {
  return queue.find(r => r.label === "SOURCE" && r.run === S.run && r.last === S.tick);
}
function feedState() {
  if (offline) return "Disconnected";
  if (S.finished) return "Replay ended";
  if (S.paused) return "Paused";
  if (!S.plant) return "Waiting for readings";
  if (Date.now()-tickChanged > Math.max(4500,3000/S.speed)) return "Feed stalled";
  return "";
}
function drawHeader() {
  const s = S, held = feedState(), f = s.current_findings;
  const observed = [currentSource()?.title,...f.map(v => describe(v)+" · #"+v.incident_id+" "+v.status)].filter(Boolean);
  const message = observed.join(" / ") || (evidenceOnly() ? "Evidence only" : s.assessment?.coverage.status === "limited" ? "Limited inputs" : "No detector finding");
  const prefix = held ? held + (s.plant ? " · Last sample" : "") : (innerWidth>480 ? "Now" : source());
  const text = prefix + (s.plant ? " · " + message : "");
  set("live",s.profile ? [s.profile.tag,s.profile.name,held].join(" · ") : text);
  $("live").title = text + " · Return to monitor";
  $("live").classList.toggle("alarm",!!observed.length || offline || (!!held && !s.profile));
  set("clock",s.tick == null ? "—" : pad(Math.floor(s.tick/60))+":"+pad(s.tick%60));
  set("src",evidenceOnly() ? "Evidence only" : s.profile ? "Offline replay" : source()+" · "+s.speed+"×");
  set("counts",evidenceOnly() ? "Detector off" : s.counts.open+" open");
  set("run",(s.profile?"":runName(s.run)+" · ")+(held || (s.assessment?.coverage.status==="limited"?"Limited inputs":"Receiving samples")));
  $("monitor").classList.toggle("on",!active);
  $("lab-btn").hidden = !s.source.lab;
  $("lab").hidden = !s.source.lab;
  set("source",s.source.name);
  renderDemo(s);
  renderLab(s);
}
function drawQueue() {
  const visible = queue.filter(r => filter==="all" || (filter==="open" ? r.incident_id && r.status!=="resolved" : r.label==="SOURCE"));
  const expired = incidents.filter(i => !queue.some(r => r.incident_id===i.id) && filter!=="source" && (filter==="all" || i.status!=="resolved"));
  const rows = visible.map(r => {
    const tag = (S.profile?"":runName(r.run)+" · ")+(r.incident_id ? "#"+r.incident_id : r.label==="REFERENCE"?"Review point":"Source alarm")+" · "+seconds(r.anchor);
    return '<button class="item'+(active===r.id?' on':'')+'" data-id="'+esc(r.id)+'"><span class="tag">'+tag+
      '</span><b>'+esc(titleFor(r.label,r.title))+'</b><small>'+esc(r.timestamp?sourceTime(r.timestamp):r.status)+' · Review →</small></button>';
  }).concat(expired.map(i => '<button class="item" data-id="log-'+i.id+'"><span class="tag">#'+i.id+' · '+i.status+
    '</span><b>'+esc(describe(i))+'</b><small>Readings expired · Incident record →</small></button>'));
  const focus = document.activeElement?.dataset.id;
  html("queue", rows.join("") || '<div class="empty">'+(filter==="source"?"No imported alarms.":filter==="open"?"No open incidents.":"No alarms in this session.")+'</div>');
  if (focus && document.activeElement===document.body) [...$("queue").children].find(el => el.dataset.id===focus)?.focus({preventScroll:true});
}
$("filters").onclick = e => {
  const f = e.target.dataset.filter;
  if (!f) return;
  filter = f;
  for (const b of $("filters").children) b.setAttribute("aria-pressed", b.dataset.filter===f);
  drawQueue();
};
$("queue").onclick = e => {
  const button = e.target.closest("[data-id]");
  if (button) openReview(button.dataset.id);
};
function saveDraft() {
  if (active && (review?.incident || review?.observations)) {
    drafts.set(draftKey(), {note:$("note").value, outcome:$("outcome").value, at:$("note").dataset.at});
  }
}
function monitor() {
  saveDraft();
  generation++;
  active = ""; review = null; selection = null;
  updateReviewUrl();
  render();
  window.scrollTo(0,0);
}
$("monitor").onclick = $("back").onclick = $("live").onclick = monitor;

async function openReview(id,refresh=false) {
  const token = ++generation;
  try {
    const logOnly = id.startsWith("log-");
    const data = logOnly ? {id, incident:incidents.find(i => "log-"+i.id===id)} : await api("/api/reviews/"+encodeURIComponent(id));
    if (token!==generation) return;
    if (logOnly && !data.incident) throw Error("Incident unavailable");
    saveDraft();
    active = id; review = data;
    selection = positions.get(id) ?? (data.label==="REFERENCE" ? data.anchor : null) ?? responseEvent(data)?.t ?? data.investigation?.checks[0]?.times[0] ?? data.anchor;
    updateReviewUrl(id);
    render();
    const item=$("queue").querySelector(".on");
    if (item && !refresh) {
      const delta=item.getBoundingClientRect().top-$("queue").getBoundingClientRect().top;
      if (delta<0 || delta+item.offsetHeight>$("queue").clientHeight) $("queue").scrollTop+=delta;
    }
    if (data.incident || data.observations) showHistory(data.incident);
    if (!refresh) {
      window.scrollTo(0,0);
      if (!data.events || selection===data.anchor) $("events").scrollTop=0;
      $("details").open = $("samples").open = false;
    }
  } catch (err) { if (token===generation) toast(err.message); }
}
$("refresh").onclick = () => openReview(active,true);
function responseEvent(d) {
  if (d.label==="ATTACK" && d.title==="Command injection") {
    return d.events.find(e=>e.kind==="mismatch" && e.t>=d.anchor);
  }
}
function firstChange(d) {
  if (d.label==="SOURCE" || d.label==="REFERENCE") return d.first_observed ?? d.anchor;
  return d.first_observed ?? Math.min(d.first_source_alarm ?? d.anchor,d.first_finding ?? d.anchor);
}

const checkNames = {
  feedback_timing:"Feedback timing", outside_write:"Outside writes", work_context:"Work records",
  pump_response:"Pump response", source_alarm:"Alarm history", input_coverage:"Missing readings",
  finding:"Detector finding", context:"Event timing", reference:"Selected sample"
};
function drawGuide() {
  const g=review.investigation, checks=g.checks;
  const c=checks.find(item=>item.kind===checkKinds.get(active)) || checks[0];
  const episode=c.kind==="source_alarm" ? g.source_episode : null;
  const times=episode ? episode.times : c.times;
  const first=episode ? review.anchor : g.from;
  const last=episode ? episode.clear ?? times.at(-1) : g.through;
  set("guide-title",episode ? "Recorded episode" : review.label==="REFERENCE" ? "Evidence through the selected sample" : "Evidence through the alarm");
  set("guide-range",first===last ? seconds(first) : first+"–"+seconds(last));
  $("checks").hidden=checks.length<2;
  html("checks",checks.map((item,i)=>'<button data-check="'+i+'" aria-pressed="'+(item===c)+'">'+
    esc(checkNames[item.kind] || "Evidence")+'</button>').join(""));
  set("check-name",checkNames[c.kind] || "Evidence");
  let observation=c.observation;
  if (episode) {
    observation="The source logged this alarm in "+times.length+" captured sample"+(times.length===1?"":"s")+".";
    observation+=episode.clear!=null ? " It recorded a clear at "+seconds(episode.clear)+"." : " No clear appears in this capture.";
  }
  set("observation",observation);
  set("uncertainty",c.uncertainty);
  set("next-team","Next check · "+c.team);
  set("next-check",c.next_check);
  const jump=(t,prefix="")=>'<button data-time="'+t+'">'+prefix+seconds(t)+'</button>';
  const links=times.length<=8 ? times : [times[0],times.at(-1)];
  const at=review.label==="REFERENCE" ? "Selected · " : "Alarm · ";
  let controls=links.map(t=>jump(t,t===review.anchor?at:"")).join("");
  if (links!==times) {
    controls+='<select aria-label="All supporting samples"><option value="">All '+times.length+' samples</option>'+
      times.map(t=>'<option value="'+t+'">'+seconds(t)+'</option>').join("")+'</select>';
  }
  if (!links.includes(review.anchor)) controls+=jump(review.anchor,at);
  if (episode?.clear!=null) controls+=jump(episode.clear,"Clear · ");
  html("jumps",controls);
}
$("checks").onclick=e=>{
  const button=e.target.closest("[data-check]");
  if (!button) return;
  const c=review.investigation.checks[+button.dataset.check];
  checkKinds.set(active,c.kind);
  drawGuide();
  selectIndex(c.times[0]-chart[0].t);
  $("checks").querySelector('[aria-pressed="true"]').focus({preventScroll:true});
};
$("jumps").onclick=e=>{
  const button=e.target.closest("[data-time]");
  if (button) selectIndex(+button.dataset.time-chart[0].t);
};
$("jumps").onchange=e=>{
  if (e.target.value) selectIndex(+e.target.value-chart[0].t);
};
function reviewHeading() {
  const d = review, c = d.coverage;
  const anchor = d.samples.find(s=>s.t===d.anchor);
  const first = firstChange(d);
  const observation = d.samples.find(s=>s.t===first);
  const ties = observation?.unknown_writes && observation?.new_devices;
  const i = d.incident;
  const ref=d.label==="REFERENCE";
  const tag = [i ? "#"+i.id+" · "+i.status : ref ? "Review point" : "Source alarm · Read only", seconds(d.anchor)];
  if (d.timestamp) tag.push(sourceTime(d.timestamp));
  if (!d.profile) tag.unshift(runName(d.run));
  if (anchor.metadata.equipment_tag) tag.unshift(anchor.metadata.equipment_tag);
  set("tag",tag.join(" · "));
  const mismatch = responseEvent(d);
  const title = mismatch ? mismatch.text+" at "+seconds(mismatch.t) : titleFor(d.label,d.title);
  set("title",title);
  const firstText = ties ? "A new device and outside write appeared together at "+seconds(first)+". Order and sender unknown." :
    d.first_observed!=null ? "First observed in this window at "+seconds(first)+" · "+d.events.find(e=>e.t===first &&
      ["device","write","timing","mismatch","coverage","context"].includes(e.kind)).text :
    "No earlier signal change established in this window.";
  const when=ref?"the selected sample":"the alarm";
  const exact=evidenceOnly() ? "Evidence only · The detector did not run." :
    anchor.findings.length ? "At "+when+" · "+anchor.findings.map(describe).join(" / ") :
    "No detector finding at "+when+"."+(anchor.t>c.first?" Earlier readings are available.":"");
  set("summary",i ? firstText : exact);
  const canNote=!!d.observations;
  set("primary",i ? "Incident record ↓" : canNote ? "Field notes"+(d.observations.length?" ("+d.observations.length+")":"")+" ↓" : "All signals ↓");
  $("primary").onclick = () => {
    if (!i && !canNote) $("details").open=true;
    $(i || canNote ? "review-log" : "details").scrollIntoView({block:"center",behavior:"instant"});
  };
  const updated = queue.find(r=>r.id===active);
  const changes = updated && (updated.count!==d.count || (i && updated.status!==i.status) ||
    (updated.note_count??0)!==(d.observations?.length??0) || updated.state!==c.state);
  const extra = c.state==="collecting" && (S.run!==d.run || S.tick>c.last || S.finished);
  const flags=ref ? "Review point" : d.count+" sample"+(d.count===1?"":"s")+" flagged · Last "+seconds(d.last);
  set("capture",seconds(c.first)+"–"+seconds(c.last)+" · "+ c.state+" · "+flags+" · Rev "+d.revision);
  set("refresh",!updated ? "Expired" : changes || extra ? "Refresh ↻" : "Refresh");
  $("refresh").title=changes || extra ? "New data available. The displayed copy and downloads stay fixed until you refresh." : "Fetch the latest saved readings and notes";
  $("refresh").disabled = !updated;
  $("capture").title = "Captured "+d.captured_at;
}
function monitorHeading() {
  const s = S, f = s.current_findings, v = f[0], a = currentSource(), held = feedState();
  const tag = [source(),held || (s.assessment?.coverage.status==="limited" ? "Limited inputs" : "Monitoring")];
  if (!s.profile) tag.splice(1,0,runName(s.run));
  if (s.metadata.equipment_tag) tag.unshift(s.metadata.equipment_tag);
  if (s.drill) tag.push(s.drill.starts_in>0?"Drill in "+s.drill.starts_in+" s":"Drill running");
  set("tag",tag.join(" · "));
  $("tag").className = "tag"+(held || v || a ? "" : " good");
  set("title", !s.plant ? held : (held ? "Last sample · " : "")+(a?.title || (v ? describe(v) : "No detector finding")));
  const info = f.map(x=>describe(x)+" · #"+x.incident_id+" "+x.status+" · "+(x.confidence || "Unrated")+" agreement");
  set("summary",info.length ? info.join(" / ") : s.plant ? (s.assessment.coverage.status==="limited" ? "Some checks lack inputs. See all signals for gaps." : (s.profile?.name || "Tank transfer")+" · "+seconds(s.tick)+" · "+(s.config.control==="pid"?"Modulating valve":"On/off pump")) : "No current observation.");
  const id = a?.id || v?.review_id || queue[0]?.id;
  $("primary").hidden = !id && !s.source.lab;
  set("primary",id ? (v || a ? "Review evidence →" : "Latest review →") : "Run a demo");
  if (evidenceOnly()) {
    set("title",a?.title || "Recorded readings");
    set("summary","Evidence only · The detector did not run. A blank cell means the reading was unavailable.");
  }
  $("primary").onclick = id ? () => openReview(id) : () => $("training").showModal();
}
function render() {
  if (!S) return;
  drawHeader(); drawQueue();
  const logOnly = review && !review.samples;
  $("board").hidden = !review && !S.plant;
  $("board").classList.toggle("review",!!review?.samples);
  $("guide").hidden = !review?.investigation?.checks.length;
  if (!$("guide").hidden) drawGuide();
  $("back").hidden = !review;
  $("snapshot").hidden = !review || logOnly;
  $("review-log").hidden = !review?.incident && !review?.observations;
  $("observation-heading").hidden = !!review?.incident || !review?.observations;
  $("operator").hidden = !review?.incident;
  $("sequence").hidden = !review || logOnly;
  $("process").hidden = !!review;
  for (const item of document.querySelectorAll(".signals,.readings,#notes,#details,#samples")) item.hidden=!!logOnly;
  $("primary").hidden=!!logOnly;
  $("tag").className = "tag";
  if (logOnly) {
    set("tag",(S.profile ? S.profile.tag+" · " : "")+"Incident #"+review.incident.id);
    set("title",describe(review.incident));
    set("summary","This review has expired. The incident record remains available.");
    return;
  }
  if (review) reviewHeading(); else monitorHeading();
  if (!$("board").hidden) drawSamples();
}

const measures = [
  ["pump_cmd","Command","On","Off"],["pump_feedback","Motor feedback","Running","Stopped"],
  ["sensor","Level A"],["sensor_b","Level B"],["power_ok","Power","OK","Lost"],
  ["new_devices","New devices"],["unknown_writes","Outside writes"],["packets","Packets / s"]
];
const allSignals = [
  ["tick","Source tick"],["outflow","Outflow"],["work_order","Work order","Open","None recorded"],
  ["bypass","Overfill trip bypass"],["feedback_age_ms","Feedback age (ms)"],
  ["feedback_measured_ms","Measured (ms)"],["feedback_received_ms","Received (ms)"],
  ["feedback_clock_shared","Shared clock","Yes","No"],["probe","Probe"],["valve_cmd","Valve command"],
  ["valve_pos","Valve position"],["switch_high","High switch"],["switch_low","Low switch"],
  ["tamper","Tamper switch"],["door","Access"],["gas_alarm","Gas alarm"],["bund","Bund"],
  ["interface","Interface"],["wall","Wall"],["it_alert","IT alert"],["seal_cmd","Seal command"],["seal_open","Seal open"]
];
function value(s,[key,name,yes="On",no="Off"]) {
  if (key==="feedback_age_ms" && s?.pump_feedback==null) return "—";
  const x = s?.[key] ?? s?.metadata?.[key];
  if (x==null) return "—";
  if (typeof x==="boolean") return x ? yes : no;
  if (key==="sensor" || key==="sensor_b") return fmt(x);
  return Number.isInteger(x) ? String(x) : x.toFixed(2);
}
function readingsTable(arr,prev,s) {
  return "<thead><tr><th>Signal</th><th>"+seconds(prev?.t)+"</th><th>"+seconds(s.t)+"</th></tr></thead><tbody>"+
    arr.map(m => {
      const a = value(prev,m), b = value(s,m);
      return "<tr><td>"+m[1]+"</td><td>"+a+'</td><td class="'+(prev && a!==b?"changed":"")+'">'+b+"</td></tr>";
    }).join("")+"</tbody>";
}
const left=45, right=18;
function plot(i) {
  if (window.drawSignalHistory?.(i)) return;
  const el = $("chart"), w = el.clientWidth, h = el.clientHeight;
  if (!w || !h) return;
  const x = j => left+(w-left-right)*j/Math.max(1,chart.length-1);
  const y = v => h-28-(h-46)*Math.min(100,Math.max(0,v))/100;
  const line = (x1,y1,x2,y2,color,dash="") => '<line x1="'+x1+'" x2="'+x2+'" y1="'+y1+'" y2="'+y2+'" stroke="'+color+'" stroke-dasharray="'+dash+'"/>';
  const label = (a,b,t,align) => '<text x="'+a+'" y="'+b+'" text-anchor="'+align+'">'+t+'</text>';
  let out="";
  for (let v=0;v<=100;v+=25) out+=line(left,y(v),w-right,y(v),"#ccd7e1")+label(left-7,y(v)+4,v+"%","end");
  const ticks=Math.min(chart.length-1,Math.floor((w-left-right)/70));
  for (let j=0;j<=ticks;j++) {
    const k=Math.round(j*(chart.length-1)/Math.max(1,ticks));
    out+=label(x(k),h-6,chart[k].t+"s",j===ticks && j>0?"end":"middle");
  }
  const mark=review && firstChange(review);
  $("mark").hidden=!mark;
  if (mark) out+=line(x(mark-chart[0].t),12,x(mark-chart[0].t),h-28,"#be6800","4 3");
  const reveal=showReal && !review && S.source.lab;
  $("truth").hidden=!reveal;
  const series=[["sensor","#006bb6",""],["sensor_b","#00826f","5 3"]];
  if (reveal) series.push(["real","#812b8e",""]);
  for (const [key,color,dash] of series) {
    let path="", pen=false;
    chart.forEach((s,j) => {
      if (s[key]==null) { pen=false; return; }
      path+=(pen?" L":" M")+x(j).toFixed(1)+" "+y(s[key]).toFixed(1);
      if (!pen && chart[j+1]?.[key]==null) path+=" l0.1 0";
      pen=true;
    });
    if (path) out+='<path d="'+path+'" stroke="'+color+'" stroke-width="2.3" fill="none" stroke-linecap="round" stroke-dasharray="'+dash+'"/>';
  }
  out+=line(x(i),12,x(i),h-28,"#183450");
  for (const [key,color] of series) {
    if (chart[i][key]!=null) out+='<circle cx="'+x(i)+'" cy="'+y(chart[i][key])+'" r="4" fill="'+color+'" stroke="#153452"/>';
  }
  if (!chart.some(s=>s.sensor!=null || s.sensor_b!=null)) out+=label(w/2,h/2,"Level data unavailable","middle");
  html("chart",out);
}
function drawSamples() {
  chart = review ? review.samples : trend;
  if (!chart.length) return;
  const i = selection == null ? chart.length-1 : Math.max(0,Math.min(selection-chart[0].t,chart.length-1));
  const s=chart[i], prev=chart[i-1];
  if (review) positions.set(active,s.t);
  $("cursor").max=chart.length-1;
  $("cursor").value=i;
  $("cursor").setAttribute("aria-valuetext",seconds(s.t));
  $("prev").disabled=i===0;
  $("next").disabled=i===chart.length-1;
  $("follow").hidden=!!review || selection==null;
  set("duration",chart.length+" samples · 1 Hz");
  set("selected",seconds(s.t));
  $("source-time").hidden=!s.metadata.timestamp;
  set("source-time",s.metadata.timestamp ? "Source time · "+sourceTime(s.metadata.timestamp) : "");
  const fields=review ? measures.concat([allSignals[2],allSignals[3]]) : measures;
  if (review && chart.some(row=>row.pump_feedback!=null && row.metadata.feedback_age_ms!=null)) fields.splice(2,0,allSignals[4]);
  html("reading",readingsTable(fields,prev,s));
  if (!$("guide").hidden) {
    for (const b of $("jumps").querySelectorAll("button")) b.setAttribute("aria-current",+b.dataset.time===s.t);
    const picker=$("jumps").querySelector("select");
    if (picker) picker.value=[...picker.options].some(o=>+o.value===s.t) ? String(s.t) : "";
  }
  html("raw",readingsTable(allSignals,prev,s));
  plot(i);
  if (review) drawEvents(s); else drawProcess(s);
  explain(s);
  if ($("samples").open) sampleTable(s);
  set("note-label","Field observation · "+seconds($("note").dataset.at ? Number($("note").dataset.at) : s.t));
}
function selectIndex(i) {
  if (!chart.length) return;
  selection=chart[Math.min(chart.length-1,Math.max(0,i))].t;
  drawSamples();
}
$("cursor").oninput = e=>selectIndex(+e.target.value);
$("prev").onclick=()=>selectIndex(+$("cursor").value-1);
$("next").onclick=()=>selectIndex(+$("cursor").value+1);
$("follow").onclick=()=>{selection=null;drawSamples();};
function point(e) {
  const box=$("chart").getBoundingClientRect();
  if ($("chart")._indexAt) return selectIndex($("chart")._indexAt(e.clientX-box.left));
  selectIndex(Math.round((e.clientX-box.left-left)/(box.width-left-right)*(chart.length-1)));
}
$("chart").onpointerdown=e=>{e.target.setPointerCapture(e.pointerId);point(e);};
$("chart").onpointermove=e=>{if(e.buttons===1) point(e);};
$("samples").ontoggle=()=>{if ($("samples").open && chart.length) sampleTable(chart[+$("cursor").value]);};
function sampleTable(s) {
  const cols=measures;
  const timed=!!s.metadata.timestamp;
  html("rows",'<table><thead><tr><th>Time</th>'+(timed?"<th>Source timestamp</th>":"")+cols.map(m=>"<th>"+m[1]+"</th>").join("")+"</tr></thead><tbody>"+
    chart.map(r=>'<tr data-time="'+r.t+'" class="'+(r===s?"on":"")+'"><td><button>'+seconds(r.t)+'</button></td>'+
      (timed?"<td>"+esc(r.metadata.timestamp)+"</td>":"")+
      cols.map(m=>"<td>"+value(r,m)+"</td>").join("")+"</tr>").join("")+"</tbody></table>");
}
function drawProcess(s) {
  set("processTime",seconds(s.t));
  const level=s.sensor==null ? null : Math.min(100,Math.max(0,s.sensor));
  const height=level===null?0:level*1.08;
  const color=s.pump_feedback==null?"#8b959d":s.pump_feedback?"#008571":"#536879";
  html("tank",'<path d="M8 100H112 M204 100H258" stroke="#8097a9" stroke-width="6"/>'+
    '<circle cx="53" cy="100" r="22" stroke="'+color+'" stroke-width="2" fill="white"/>'+
    '<path d="M43 88l24 12-24 12Z" fill="'+color+'"/>'+
    '<rect x="111" y="15" width="94" height="116" rx="5" stroke="#6688a3" stroke-width="2" fill="#f2f8fb"/>'+
    '<rect x="115" y="'+(127-height)+'" width="86" height="'+height+'" fill="#a1d9f4"/>'+
    '<path d="M112 35h92m-92 74h92" stroke="#7196ac" stroke-dasharray="4 4"/>'+
    '<text x="158" y="80" text-anchor="middle" style="font:600 18px Consolas;fill:#103455">'+fmt(s.sensor)+'</text>'+
    '<text x="53" y="145" text-anchor="middle">Motor</text><text x="158" y="148" text-anchor="middle">Level A</text>');
  html("processInfo",'<b>'+value(s,measures[1])+' · '+fmt(s.sensor)+'</b><p>Outflow &nbsp; '+value(s,allSignals[1])+'</p>'+
    '<p>Power &nbsp; '+value(s,measures[4])+'</p><p>Packets / s &nbsp; '+value(s,measures[7])+'</p>'+
    (S.config.control==="pid" ? '<p>Valve &nbsp; '+value(s,allSignals[9])+'</p>':""));
}
function drawEvents(s) {
  const grouped=new Map();
  for (const event of review.events) {
    if (!grouped.has(event.t)) grouped.set(event.t,[]);
    grouped.get(event.t).push(event);
  }
  const rows=[...grouped].map(([t,group])=>{
    const physical=group.filter(e=>e.kind!=="finding");
    const ties=physical.length>1 ? "Same sample. Order unknown. " : "";
    const readings=physical.map(e=>e.text);
    const finding=group.filter(e=>e.kind==="finding").map(e=>"Rule result · "+e.text.replace(/^ATTACK /,"Suspected attack ")).join(" / ");
    return '<button class="ev" data-time="'+t+'"><time>'+seconds(t)+'</time><b>'+esc(readings.join(" · ") || finding)+'</b>'+
      '<small>'+esc(ties+(readings.length?finding:"")+(t===review.anchor?" · Review anchor":""))+'</small></button>';
  });
  html("events",rows.join("") || '<div class="empty">No recorded transitions.</div>');
  const container=$("events");
  const old=container.querySelector(".on");
  if (old) old.classList.remove("on");
  const cur=container.querySelector('[data-time="'+s.t+'"]');
  if (cur) {
    cur.classList.add("on");
    const delta=cur.getBoundingClientRect().top-container.getBoundingClientRect().top;
    if (delta<0 || delta+cur.offsetHeight>container.clientHeight) container.scrollTop+=delta;
  }
}
$("board").addEventListener("click",e=>{
  const target=e.target.closest("[data-time]");
  if (target && chart.length) {
    const t=+target.dataset.time;
    selectIndex(t-chart[0].t);
    if (target.closest("#rows")) $("rows").querySelector('[data-time="'+t+'"] button')?.focus({preventScroll:true});
  }
});

function explain(s) {
  const d = review, a = d ? d.assessment : S.assessment, limited=a.coverage.status==="limited";
  const live = !d && s.t===S.tick;
  const findings = d ? s.findings : live ? S.current_findings : [];
  const write = a.basis==="recorded_foreign_write", timing=a.basis==="feedback_timing";
  const team = write ? "Controls and maintenance" : timing ? "Instrumentation" :
    a.basis==="contextual_suspicion" ? "Operations and maintenance" : "Operations";
  const alt=write ? "The sender and authorisation are unknown. A maintenance tool or operator error could explain the write." :
    a.alternatives.join(" ") || (d ? "No detector finding at the alarm. The source alarm still needs review." :
      limited ? "Some inputs are missing. A quiet sample cannot rule out a problem." : "No rule fired on the available inputs.");
  let check=d && a.basis==="no_verdict" ? "Verify the original alarm and its timestamp against the equipment log." : write ? "Compare the command log with approved work and identify the sender." :
    a.next_checks.join(" ") || (d ? "Confirm the original alarm and its timestamp against the equipment log." : "");
  let text = "";
  if (!$("guide").hidden) {
    text='<strong>Selected sample · '+seconds(s.t)+'</strong><p>'+
      esc(evidenceOnly() ? "Evidence only. The detector did not run." : findings.map(describe).join(" / ") || "No detector finding on this sample.")+'</p>';
  } else {
    text="<strong>"+(d || findings.length?"Still uncertain":"Input coverage")+"</strong><p>"+esc(evidenceOnly() ? "Evidence only. The detector did not run." : alt)+"</p>";
    if (check) text+='<strong class="blue">Next check · '+team+'</strong><p>'+esc(check)+'</p>';
  }
  if (d) {
    const first=firstChange(d);
    const jump=d.first_observed!=null?"Jump to first change":d.label==="REFERENCE"?"Jump to review point":"Jump to alarm";
    text+='<button data-time="'+first+'">'+jump+' · '+seconds(first)+'</button>';
    text+='<p>First in this window · Source alarm '+seconds(d.first_source_alarm)+(evidenceOnly()?"":" · Detector "+seconds(d.first_finding))+'</p>';
    if (d.coverage.prefix_missing || d.coverage.suffix_missing) text+='<p>'+[d.coverage.prefix_missing?"Earlier history incomplete":"",d.coverage.suffix_missing?(d.coverage.state==="collecting"?"Collecting later readings":"Later history incomplete"):""].filter(Boolean).join(" · ")+'</p>';
  } else {
    text+='<p>'+a.coverage.groups.filter(g=>!g.optional && g.status==="available").length+' of '+a.coverage.groups.filter(g=>!g.optional).length+' core signal groups available.</p>';
    if (S.source.lab && !S.drill && queue.length) text+='<button id="start-demo">Choose a training scenario</button>';
  }
  if (d && s.findings.length) {
    const evidence=s.findings.flatMap(f=>f.evidence);
    const conflicts=s.findings.flatMap(f=>f.conflicts);
    if (evidence.length) text+='<strong>Rule support · '+seconds(s.t)+'</strong><p>'+esc(evidence.join(" / "))+'</p>';
    if (conflicts.length) text+='<strong class="amber">Conflicting evidence</strong><p>'+esc(conflicts.join(" / "))+'</p>';
  }
  const work=s.work_context || (s.work_order==null?"No permit data":s.work_order?"Open work order":"No work order recorded");
  const context=work+" · Overfill trip bypass "+(s.bypass==null?"unknown":s.bypass?"on":"off");
  text+='<strong>Work context · '+seconds(s.t)+'</strong><p>'+context+'. '+(s.work_order?"Verify the specific job. Other causes remain possible.":"Check the maintenance log before attributing intent.")+'</p>';
  html("notes",text);
  if ($("start-demo")) $("start-demo").onclick=()=>$("training").showModal();
  let support='<b>Selected sample · '+seconds(s.t)+'</b><p>— means unavailable. The console clock and the source tick can differ.</p>';
  if (s.pump_feedback==null || s.metadata.feedback_age_ms==null) support+='<p>Feedback age unknown. Verification requires a motor reading and two timestamps on a shared clock.</p>';
  if (s.metadata.timestamp) support+='<p>Source timestamp · '+esc(sourceTime(s.metadata.timestamp))+'</p>';
  if (evidenceOnly()) support+='<p>Evidence only. Missing signals cannot rule out an event.</p>';
  else if (!live && !d) support+='<p>Review an alarm to inspect historical findings.</p>';
  else if (!findings.length) support+='<p>No detector finding on this sample.</p>';
  for (const f of findings) {
    support+='<b>'+esc(describe(f))+" · "+esc(f.confidence || "Unrated")+' agreement</b><p>'+esc(f.reason)+'</p>';
    for (const name of ["evidence","conflicts"]) if (f[name].length) support+='<p>'+ (name==="evidence"?"Support":"Conflicts")+' · '+esc(f[name].join(" / "))+'</p>';
  }
  for (const r of s.rules || (live ? S.rules : null) || []) {
    support+='<p>'+esc(r.rule.replaceAll("_"," "))+(s.tick==null?" · Playback ticks ":" · Source ticks ")+r.from_tick+"–"+r.to_tick+" · "+esc(r.inputs.join(", "))+(r.from_tick<chart[0].plant_t?" · Starts before this window":"")+'</p>';
  }
  support+='<b>'+(d?"At the review anchor · "+seconds(d.anchor):"Latest sample · "+seconds(S.tick))+'</b><p>'+esc(a.summary)+'</p>';
  if (!evidenceOnly()) support+='<p>Agreement describes rule results. It cannot establish intent or the probability of an attack.</p>';
  const gaps=a.coverage.groups.flatMap(g=>g.missing);
  if (gaps.length) support+='<p>Unavailable · '+esc([...new Set(gaps)].join(", "))+'</p>';
  html("support",support);
}
function showHistory(inc) {
  if (inc) {
    set("case-status",[inc.status,inc.owner,inc.outcome].filter(Boolean).join(" · "));
    html("history",inc.history.slice().reverse().map(h=>'<p><small>'+(h.restored?"Restored · ":"")+esc(h.time)+" · "+esc(h.who)+'</small><b>'+esc(h.what)+'</b> '+esc(h.note)+'</p>').join(""));
  } else {
    html("history",review.observations.slice().reverse().map(h=>'<p><small>'+(h.restored?"Restored · ":"")+esc(h.who)+" · Logged "+esc(sourceTime(h.time))+
      '</small><button data-time="'+h.t+'">'+seconds(h.t)+(h.timestamp?" · "+esc(sourceTime(h.timestamp)):"")+'</button> '+esc(h.note)+'</p>').join("") ||
      '<p class="sub">No notes yet. Select a reading, then record what you checked. Save a handoff or Case JSON before stopping the console.</p>');
  }
  $("ack").hidden=inc?.status!=="new";
  $("closure").hidden=!inc || inc.status==="resolved";
  $("outcome").innerHTML='<option value="">Select outcome…</option>'+outcomes.map(o=>'<option>'+esc(o)+'</option>').join("");
  const draft=drafts.get(draftKey());
  $("note").value=draft?.note || "";
  $("note").dataset.at=draft?.at || "";
  $("outcome").value=draft?.outcome || "";
  noteTime();
}
function noteTime() {
  const input=$("note");
  if (!input.value.trim()) input.dataset.at="";
  else if (!input.dataset.at && review?.samples) input.dataset.at=selection;
  set("note-label","Field observation"+(review?.samples?" · "+seconds(Number(input.dataset.at || selection)):""));
}
$("note").oninput=noteTime;
async function act(action) {
  const key=active, inc=review.incident, who=$("who").value.trim(), outcome=$("outcome").value;
  const savedKey=draftKey();
  const raw=$("note").value.trim();
  if (!who) { $("who").focus(); return toast("Enter your name before saving."); }
  if (!inc && action!=="note") return;
  if (action==="resolve" && !outcome) return toast("Select an outcome first.");
  if (action==="resolve" && inc.label==="ATTACK" && outcome!=="Confirmed attack" && !raw) {
    $("note").focus();
    return toast("Record how you ruled out an attack before closing this case.");
  }
  if (action==="note" && !raw) return toast("Enter a field observation.");
  const t=+$("note").dataset.at || selection;
  const note=raw && review.samples ? (S.profile?.tag || runName(review.run))+" · "+seconds(t)+" · "+raw : raw;
  const controls=[$("note-btn"),$("ack"),$("resolve"),$("note"),$("outcome"),$("open-handoff")];
  controls.forEach(b=>b.disabled=true);
  try {
    if (inc) await api("/api/incidents/"+inc.id+"/"+action,{who,note,outcome,session});
    else await api("/api/reviews/"+encodeURIComponent(key)+"/note",{who,note:raw,t,session});
    queueVersion="";
    drafts.delete(savedKey);
    if (draftKey()===savedKey) {
      $("note").value=""; $("outcome").value="";
      if (!review.samples) incidents=(await api("/api/incidents")).items;
      if (draftKey()===savedKey) await openReview(key,true);
    }
    if (S.profile) window.dispatchEvent(new Event("incident-updated"));
    toast(inc?"Incident #"+inc.id+" updated.":"Observation added to the review at "+seconds(t)+".");
  } catch (err) { toast(err.message); }
  finally { controls.forEach(b=>b.disabled=false); }
}
$("ack").onclick=()=>act("ack");
$("note-btn").onclick=()=>act("note");
$("resolve").onclick=()=>act("resolve");
function csvCell(value) {
  if (value==null) return "";
  if (typeof value==="boolean") return value ? "1" : "0";
  if (typeof value==="number") return String(value);
  const text=String(value);
  const escaped=/^[\s\u0000-\u001f]*[=+\-@]/.test(text) || /^[\t\r\n]/.test(text) ? "'"+text : text;
  return '"'+escaped.replaceAll('"','""')+'"';
}
function samplesCsv(d) {
  const rows=d.samples.map(({metadata,findings,rules,...sample})=>({
    ...(d.profile ? {site:d.profile.site,equipment_name:d.profile.name,recording_sha256:d.profile.recording_sha256,
      analysis:d.profile.mode||"detector",review_type:d.label} : {}),
    review_id:d.id,source:d.source,run:d.run,anchor:d.anchor,revision:d.revision,captured_at:d.captured_at,
    ...sample,...metadata,findings:JSON.stringify(findings),rules:JSON.stringify(rules)
  }));
  const keys=Object.keys(rows[0]);
  return [keys,...rows.map(r=>keys.map(k=>r[k]))].map(row=>row.map(csvCell).join(",")).join("\r\n")+"\r\n";
}
function download(ext) {
  const d=review, isJson=ext==="json";
  const data=isJson?JSON.stringify(d,null,2):samplesCsv(d);
  const blob=new Blob([data],{type:isJson?"application/json":"text/csv;charset=utf-8"});
  const a=document.createElement("a");
  a.href=URL.createObjectURL(blob);
  a.download=(d.profile ? d.profile.tag+"-" : "")+"review-"+d.id+"-r"+d.revision+"."+ext;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
}
$("save-json").onclick=()=>download("json");
$("save-csv").onclick=()=>download("csv");
$("name").value=$("who").value;
$("who").oninput=()=>$("name").value=$("who").value;
$("name").oninput=()=>{ $("who").value=$("name").value; store.set("foa-who",$("name").value.trim()); };
$("shift").onclick=$("settings-btn").onclick=()=>$("settings").showModal();
$("lab-btn").onclick=()=>$("training").showModal();
for (const b of document.querySelectorAll("[data-close]")) b.onclick=()=>b.closest("dialog").close();
async function poll() {
  try {
    const fresh=await api("/api/state"+(S?.tick!=null?"?since="+S.tick:""));
    const restart=session && session!==fresh.session;
    const reset=!S || S.run!==fresh.run || restart;
    if (restart) {
      generation++; active=""; review=null; positions.clear(); drafts.clear(); checkKinds.clear(); queueVersion="";
      history.replaceState(null,"",location.pathname);
      toast("Server restarted. The previous session’s reviews have expired.");
    }
    if (reset) { trend=[]; if (!review) selection=null; }
    if (fresh.tick!==previousTick || reset) { tickChanged=Date.now(); previousTick=fresh.tick; }
    if (!restart && S && fresh.alarms>S.alarms && $("sound").checked) beep();
    const initial=!S;
    session=fresh.session;
    trend=trend.concat(fresh.trend).slice(-600);
    S=fresh;
    const version=session+"-"+S.review_version+"-"+S.log_version;
    if (queueVersion!==version) {
      const [r,log]=await Promise.all([api("/api/reviews"),api("/api/incidents")]);
      queue=r.items; incidents=log.items; outcomes=log.outcomes; queueVersion=version;
    }
    offline=false;
    render();
    if (initial && location.hash) {
      const key=location.hash.slice(1);
      if (queue.some(r=>r.id===key)) openReview(key);
      else toast("The selected review has expired.");
    }
  } catch (err) {
    offline=true;
    if (S) render();
    else { set("live","Disconnected"); set("title","Waiting for the console server"); }
    console.error(err);
  } finally { setTimeout(poll,800); }
}
window.addEventListener("resize",()=>{if (chart.length && !$("board").hidden && !$("chart").closest("section").hidden) plot(+$("cursor").value);});
if (!document.body.hasAttribute("data-site")) window.addEventListener("DOMContentLoaded",poll);
