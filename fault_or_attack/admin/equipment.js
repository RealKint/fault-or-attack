"use strict";
// Site recordings have ended. Only the incident log can change during a review.
let siteInfo=null, unitRequest=0, switching=false, refreshTimer=null;
const lastView=new Map();

function drawEquipment(site) {
  const p=S.profile;
  document.body.classList.add("site");
  document.body.classList.toggle("evidence",evidenceOnly());
  $("equipment").hidden=false;
  $("resumed-note").hidden=!p.resumed;
  if (p.resumed) set("resumed-note","Resumed from "+sourceTime(p.resumed.saved_at)+". Check imported operator names and decisions against the original records.");
  const title=document.querySelector(".asset");
  title.textContent="/  "+site.site;
  title.title=site.site;
  set("site-count",evidenceOnly() ? "Evidence only" : site.equipment.reduce((sum,x)=>sum+x.open,0)+" open");
  const count=x=>evidenceOnly() ? x.alarm_log===false ? "No alarm log" :
    x.source_alarms+" alarm"+(x.source_alarms===1?"":"s") : x.open+" open"+(x.limited?" · limited":"");
  const current=site.equipment.find(x=>x.tag===p.tag);
  $("find-time").hidden=!current.can_find;
  $("queue-limit").hidden=!(current.retained_alarms<current.source_alarms);
  set("queue-limit","Showing "+current.retained_alarms+" of "+current.source_alarms+
      " source alarms. Older captures have expired.");
  const option=x=>x.tag+" · "+x.name+" · "+count(x);
  const focus=document.activeElement?.dataset.unit;
  html("units",site.equipment.map(x=>'<button class="item'+(x.tag===p.tag?' on':'')+'" data-unit="'+esc(x.tag)+
    '" aria-pressed="'+(x.tag===p.tag)+'" title="'+esc(option(x))+'"><b class="num">'+esc(x.tag)+'</b><span class="unit-name">'+
    esc(x.name)+'</span><small class="'+(x.open || x.limited?"amber":"")+'">'+count(x)+'</small></button>').join(""));
  if (focus && document.activeElement===document.body) {
    [...$("units").children].find(b=>b.dataset.unit===focus)?.focus({preventScroll:true});
  }
  html("pick-unit",site.equipment.map(x=>'<option value="'+esc(x.tag)+'">'+esc(option(x))+'</option>').join(""));
  $("pick-unit").value=p.tag;
  set("unit-label",p.tag+" · "+S.source.rows+" samples");
  $("monitor").querySelector("b").textContent=p.tag+" · Last sample";
  $("filters").querySelector('[data-filter="open"]').hidden=evidenceOnly();
  $("process").querySelector("h2").textContent=p.name;
  const shift=$("settings").querySelector('a[href$="/export.csv"]');
  shift.href=apiUrl("/api/export.csv");
  shift.hidden=evidenceOnly();
  $("sound").closest("label").hidden=true;
  set("shift",evidenceOnly()?"Recording report ↗":"Shift record ↗");
  $("settings").querySelector('a[href$="/report.json"]').href=apiUrl("/api/report.json");
  set("settings-title",p.tag+(evidenceOnly()?" · Recording report":" · Operator and shift record"));
  set("export-hint","This report describes the last sample. Open a review and choose Case JSON to save its evidence.");
  document.title=p.tag+" · "+site.site+" · Fault or Attack";
}
$("units").onclick=e=>{
  const b=e.target.closest("[data-unit]");
  if (b) chooseUnit(b.dataset.unit);
};
$("pick-unit").onchange=e=>chooseUnit(e.target.value);
$("view-profile").onclick=()=>{
  const p=S.profile, cfg=p.settings;
  set("profile-title",p.tag+" · "+p.name);
  set("profile-site",p.site+" · "+S.source.rows+" samples · 1 per second");
  const fields=cfg?[
    ["Pump inflow",cfg.pump_flow+" % level/s"],
    ["Normal outflow",cfg.demand+" % level/s"],
    ["Sensor noise","±"+cfg.sensor_noise+" % level"],
    ["Normal network traffic",cfg.normal_packets+" packets/s"],
    ["Low / high alarm",cfg.low_alarm+"% / "+cfg.high_alarm+"%"]
  ]:[["Analysis","Evidence only"],["Detector","Off"]];
  html("limits",fields.map(([k,v])=>"<tr><td>"+k+"</td><td>"+esc(v)+"</td></tr>").join(""));
  const remapped=Object.entries(p.columns).map(([k,v])=>v+" → "+k+(p.present?" · "+p.present[k]+" / "+p.rows:""));
  set("mapping",p.present ? remapped.join("\n") : remapped.length ? remapped.join(" · ")+". Other signals use their standard names." : "All signals use their standard names.");
  $("profile").querySelector("small").textContent=p.present ?
    "Counts show rows with a value. A missing measurement cannot confirm that equipment was off." :
    "These values come from the site file. Check them against the equipment records before relying on a finding.";
  set("digest",p.recording_sha256);
  $("profile").showModal();
};

// Stage all three responses before changing the selected equipment. A slower earlier
// request must never replace a newer selection or redirect a pending operator action.
async function chooseUnit(tag, initial=false) {
  const entry=siteInfo.equipment.find(x=>x.tag===tag);
  if (!entry) return;
  if ($("note-btn").disabled) {
    $("pick-unit").value=S.profile.tag;
    return toast("Wait for the incident update to finish.");
  }
  const token=++unitRequest;
  const previous=S?.profile.tag;
  switching=true;
  $("equipment").setAttribute("aria-busy","true");
  document.querySelector("main").inert=true;
  clearTimeout(refreshTimer);
  try {
    if (previous===tag && session===entry.session) return;
    const [fresh,r,log]=await Promise.all(["/api/state","/api/reviews","/api/incidents"].map(path=>api(path,undefined,tag)));
    if (token!==unitRequest) return;
    if (fresh.profile?.tag!==tag || fresh.session!==entry.session) throw Error("Recording changed. Reload to review the new session.");
    saveDraft();
    if (previous) lastView.set(session,active);
    generation++;
    S=fresh; session=S.session; trend=S.trend; queue=r.items; incidents=log.items; outcomes=log.outcomes;
    active=""; review=null; chart=[]; selection=null; offline=false;
    $("details").open=$("samples").open=false;
    $("note").value=""; $("note").dataset.at="";
    $("history").textContent="";
    $("filters").querySelector('[data-filter="all"]').click();
    drawEquipment(siteInfo);
    monitor();
    const key=initial && initialReview ? initialReview : lastView.get(session) ?? entry.review_id;
    if (key) {
      if (queue.some(item=>item.id===key) || incidents.some(i=>"log-"+i.id===key)) await openReview(key);
      else toast("This review is unavailable for "+tag+". Select a case from its queue.");
    }
  } catch (err) {
    if (token!==unitRequest) return;
    if (S) $("pick-unit").value=previous;
    else set("title","Waiting for the site recording");
    toast(err.message);
  } finally {
    if (token===unitRequest) {
      switching=false;
      $("equipment").removeAttribute("aria-busy");
      document.querySelector("main").inert=false;
      if (S) $("pick-unit").value=S.profile.tag;
      scheduleRefresh();
    }
  }
}

const initialReview=location.hash.slice(1);
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer=setTimeout(refreshSite,3000);
}
async function refreshSite() {
  clearTimeout(refreshTimer);
  if (switching) return;
  const token=++unitRequest;
  try {
    const site=await api("/api/site");
    if (token!==unitRequest) return;
    if (!site?.equipment?.length) throw Error("Site unavailable. Reload the console.");
    if (!S) {
      siteInfo=site;
      const requested=new URLSearchParams(location.search).get("asset");
      const unit=site.equipment.find(x=>x.tag===requested) || site.equipment[0];
      await chooseUnit(unit.tag,true);
      if (requested && requested!==unit.tag) toast("Unknown equipment. Showing "+unit.tag+" instead.");
      return;
    }
    const unit=site.equipment.find(x=>x.tag===S.profile.tag);
    if (unit?.session!==session) {
      // A restart invalidates the recording behind every open case and download.
      if (!offline) toast("Site session ended. Reload before saving any changes.");
      offline=true;
      $("equipment").inert=true;
      $("settings").querySelectorAll("a").forEach(a=>a.removeAttribute("href"));
      $("review-log").inert=true;
      drawHeader();
      return;
    }
    if (unit.log_version!==S.log_version || (unit.review_version!=null && unit.review_version!==S.review_version)) {
      const [fresh,r,log]=await Promise.all([api("/api/state?since="+S.tick),api("/api/reviews"),api("/api/incidents")]);
      if (token!==unitRequest) return;
      if (fresh.session!==session) throw Error("Recording changed. Reload the console.");
      S=fresh; queue=r.items; incidents=log.items; outcomes=log.outcomes;
      render();
    }
    offline=false;
    siteInfo=site;
    drawHeader();
    drawEquipment(site);
  } catch (err) {
    if (token!==unitRequest) return;
    offline=true;
    if (S) drawHeader();
    else { set("live","Disconnected"); set("title","Waiting for the site recording"); }
    console.error(err);
  } finally {
    if (token===unitRequest) scheduleRefresh();
  }
}
window.addEventListener("DOMContentLoaded",refreshSite);
window.addEventListener("incident-updated",refreshSite);
