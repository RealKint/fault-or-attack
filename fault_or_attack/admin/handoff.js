"use strict";
// The preview, print and file all use this one frozen capture, including only saved observations.
(() => {
  const css=`*{box-sizing:border-box}
:root{font:14px/1.45 "Segoe UI",Arial,sans-serif;color:#132a40;background:#edf1f4;font-variant-numeric:tabular-nums}
body{margin:0;padding:18px}
article{background:white;border:1px solid #ced6df;max-width:800px;margin:auto;padding:28px 34px;overflow-wrap:anywhere}
header,footer{display:flex;align-items:baseline;justify-content:space-between;gap:10px;flex-wrap:wrap}
header{border-bottom:3px solid #154a71;padding-bottom:9px;color:#10436a}
header strong{font-size:16px;letter-spacing:.01em}
header span,.eyebrow{text-transform:uppercase;letter-spacing:.09em;font-size:11px;font-weight:700}
.eyebrow{color:#395670;margin-top:16px}
h1,h2,h3,p{margin:0}
h1{font-size:24px;line-height:1.2;margin:3px 0 7px}
h2{font-size:14px;color:#134a75;margin:16px 0 6px;padding-bottom:4px;border-bottom:1px solid #c3d0da;break-after:avoid}
h3{font-size:13px;font-weight:650}
p{margin:4px 0}
.sub,small{font-size:12px;color:#48627a}
.scope{border-left:3px solid #1680b4;padding:5px 12px;margin-top:12px;background:#f0f6f9;font-size:13px}
section.check{display:grid;grid-template-columns:1fr 1fr;gap:22px;padding:9px 0;break-inside:avoid}
section.check+section.check{border-top:1px solid #dfe6ec}
.check h3{color:#164f7a}
.check p{font-size:13px;line-height:1.4}
.check p.limit{color:#576a7d;font-size:12px}
table{border-collapse:collapse;width:100%;font-size:12px;line-height:1.32;text-align:right}
td,th{padding:5px 6px;border-bottom:1px solid #d9e3ec;vertical-align:top}
th{font-size:11px;background:#eff4f7;color:#304b62;font-weight:600}
td:first-child,th:first-child,td:last-child,th:last-child{text-align:left}
td:not(:last-child),th:not(:last-child){white-space:nowrap;overflow-wrap:normal}
td:last-child,th:last-child{width:100%;padding-left:10px}
.strip{display:block;width:100%;margin:0 0 10px;break-inside:avoid}
.strip text{font:11px "Segoe UI",Arial,sans-serif;fill:#2b465f}
tr{break-inside:avoid}
.active td{background:#e7f3fa;font-weight:650}
.active td:first-child{border-left:3px solid #0576aa}
.observation{border-top:1px solid #e3e9ef;padding:6px 0;break-inside:avoid;font-size:13px}
.observation p{white-space:pre-wrap;margin:3px 0}
.observation small{display:block}
footer{margin-top:16px;border-top:2px solid #214a68;padding-top:7px;color:#456079;font-size:11px}
footer code{word-break:break-all;font-size:10px}
footer p{margin:1px 0}
@media screen and (max-width:580px){
  body{padding:0}article{padding:14px;border:0}h1{font-size:20px}section.check{grid-template-columns:1fr;gap:5px}
  table,tbody,tr{display:block;width:100%;text-align:left}
  table thead,.strip{display:none}
  table tr{padding:6px 8px;border-bottom:1px solid #d6e0eb}
  table td{display:inline-block;text-align:left;border:0;padding:3px 7px 3px 0}
  td[data-heading]::before{content:attr(data-heading);display:block;font-size:10px;color:#48627a}
  td:first-child,td:last-child{display:block}td:first-child br{display:inline}
  td:first-child{font-weight:650}td:last-child{padding-left:0}
  tr.active{background:#e7f3fa;border-left:3px solid #0576aa}tr.active td:first-child{border-left:0}
  header span{font-size:10px}
}
@page{size:A4;margin:13mm 14mm}
@media print{
  :root,body{background:white;font-size:10pt}
  body{padding:0}article{border:0;max-width:none;padding:0}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  section.check{padding:6px 0;font-size:10pt}h2{margin-top:11px}
  header,.scope,footer{break-inside:avoid}
}`;
  const txt=(tag,text,cls="")=>"<"+tag+(cls?' class="'+cls+'"':"")+">"+esc(text)+"</"+tag+">";
  const stamp=s=>s.metadata.timestamp ? sourceTime(s.metadata.timestamp) :
    s.tick!=null ? "Source tick "+s.tick : "No source timestamp or tick";
  const position=(second,d)=>d.samples[second-d.samples[0].t];
  function selectedRows(d) {
    const relevant=new Set([d.anchor]);
    const push=t=>{ if (t!=null && position(t,d)) relevant.add(t); };
    push(d.first_observed);
    push(d.investigation.source_episode?.clear);
    for(const c of d.investigation.checks) {
      push(c.times[0]);push(c.times.at(-1));
    }
    for(const o of d.observations||[]) push(o.t);
    for(const ev of d.events) if(["mismatch","agreement","timing","source","write","device"].includes(ev.kind)) push(ev.t);
    for(const c of d.investigation.checks) c.times.forEach(push);
    return [...relevant].slice(0,12).sort((a,b)=>a-b).map(t=>position(t,d));
  }
  function motorStrip(d) {
    if (!d.samples.some(s=>s.pump_cmd!=null && s.pump_feedback!=null)) return "";
    const n=d.samples.length, x=j=>+(93+538*j/n).toFixed(2);
    const scale=x(1)-x(0), focus=x(d.anchor-d.coverage.first+.5);
    const path=(commands,color,width=1.7)=>'<path d="'+commands+'" stroke="'+color+'" stroke-width="'+width+'" fill="none"/>';
    const label=(at,y,text,align="start")=>'<text x="'+at+'" y="'+y+'" text-anchor="'+align+'">'+esc(text)+'</text>';
    let svg='<svg class="strip" viewBox="0 0 642 85" role="img" aria-label="Recorded command and motor feedback. Shading indicates disagreement.">';
    svg+='<defs><pattern id="gap" patternUnits="userSpaceOnUse" width="5" height="5"><path d="M0 5L5 0" stroke="#a8b7c4"/></pattern></defs>';
    for (let j=0;j<n;j++) {
      const r=d.samples[j];
      if (r.pump_cmd!=null && r.pump_feedback!=null && r.pump_cmd!==r.pump_feedback) {
        svg+='<rect x="'+x(j)+'" y="4" width="'+Math.max(1,scale+.1)+'" height="49" fill="#ffe5a6"/>';
      }
    }
    for(const [key,name,y,color] of [["pump_cmd","Command",8,"#0068ac"],["pump_feedback","Feedback",35,"#04785e"]]) {
      svg+=label(2,y+11,name)+label(86,y+4,"1","end")+label(86,y+18,"0","end");
      svg+=path("M93 "+y+"H631M93 "+(y+14)+"H631","#d0dbe5",.8);
      let trace="",prev=null;
      for(let j=0;j<n;j++) {
        const v=d.samples[j][key];
        if(v==null) {
          svg+='<rect x="'+x(j)+'" y="'+(y-3)+'" width="'+scale+'" height="20" fill="url(#gap)"/>';
        } else {
          const h=y+(v?0:14);
          trace+=(prev==null?"M"+x(j)+" "+h:prev===v?"":"V"+h)+"H"+x(j+1);
        }
        prev=v;
      }
      if(trace) svg+=path(trace,color);
    }
    const count=Math.min(n,7);
    for(let j=0;j<count;j++) {
      const index=Math.round(j*(n-1)/Math.max(1,count-1));
      svg+=label(x(index+.5),67,seconds(d.samples[index].t),count===1?"middle":j===count-1?"end":j===0?"start":"middle");
    }
    svg+=path("M"+focus+" 1V54","#ac4328",1.5);
    return svg+label(2,82,"1 on · 0 off · Amber shows disagreement · Hatching marks missing data · Red line at "+seconds(d.anchor))+"</svg>";
  }
  function evidenceTable(d) {
    const rows=selectedRows(d);
    const columns=[
      ["pump_cmd","Command","On","Off"],["pump_feedback","Feedback","Running","Stopped"],
      ["sensor","Level A"],["unknown_writes","Writes"],["feedback_age_ms","Delay (ms)"]
    ].filter(m=>rows.some(s=>value(s,m)!=="—"));
    let text="<table><thead><tr><th>Time</th>"+columns.map(m=>txt("th",m[1])).join("")+"<th>Event or observation</th></tr></thead><tbody>";
    for(const s of rows) {
      const items=d.events.filter(e=>e.t===s.t && !["finding","quiet"].includes(e.kind));
      const parts=items.map(e=>e.text);
      if (s.t===d.anchor) {
        if (d.incident) parts.unshift("Detector finding");
        if (d.label==="REFERENCE") parts.unshift("Review point");
      }
      if (!parts.length && (d.observations||[]).some(o=>o.t===s.t)) parts.push("Field note");
      if (!parts.length && s.pump_cmd!=null && s.pump_feedback!=null && s.pump_cmd!==s.pump_feedback) parts.push("Command and feedback differ");
      text+='<tr'+(s.t===d.anchor?' class="active"':"")+'>';
      text+='<td>'+esc(seconds(s.t))+(s.metadata.timestamp?'<br>'+esc(s.metadata.timestamp.slice(11,19)):"")+"</td>";
      text+=columns.map(m=>'<td data-heading="'+esc(m[1])+'">'+esc(value(s,m))+"</td>").join("")+txt("td",parts.join(" · ")||"Supporting sample")+"</tr>";
    }
    return text+"</tbody></table>";
  }
  function facts(d,at) {
    const checks=d.investigation.checks;
    let out="";
    const episode=d.investigation.source_episode;
    for(const item of checks) {
      const label=checkNames[item.kind]||"Evidence";
      let observed=item.observation;
      if (item.kind==="source_alarm" && episode) {
        observed="The source recorded this alarm in "+episode.times.length+" sample"+(episode.times.length===1?"":"s")+".";
        observed+=episode.clear!=null ? " It recorded a clear at "+seconds(episode.clear)+"." : " There is no clear in the capture.";
      }
      out+='<section class="check"><div>'+txt("h3",label)+txt("p",observed)+'</div><div>'+
        txt("h3","Next check · "+item.team)+txt("p",item.next_check)+txt("p",item.uncertainty,"limit")+'</div></section>';
    }
    const gaps=[];
    if (at.pump_cmd==null || at.pump_feedback==null) gaps.push("command and motor comparison");
    if (at.metadata.feedback_age_ms==null || at.pump_feedback==null) gaps.push("verified feedback delay");
    if (at.unknown_writes==null) gaps.push("outside writes");
    if (at.new_devices==null) gaps.push("new devices");
    if (at.work_order==null) gaps.push("work order");
    if (at.sensor==null) gaps.push("level A");
    if (at.sensor_b==null) gaps.push("level B");
    if (gaps.length) out+=txt("p","Unavailable at "+seconds(d.anchor)+" · "+gaps.join(", ")+".","sub");
    return out;
  }
  function notes(d) {
    const entries=d.incident?.history||d.observations||[];
    const title=d.incident?"Incident record":"Field observations";
    let out=txt("h2",title);
    if (!entries.length) return out+txt("p","No field observations were saved in this review.","sub");
    for(const item of entries) {
      const s=item.t!=null ? position(item.t,d) : null;
      out+='<div class="observation">'+txt("b",(item.restored?"Restored · ":"")+item.who+(item.what?" · "+item.what:"")+(s?" · "+seconds(item.t):""))+
        txt("small",(s?"Reading "+stamp(s)+" · ":"")+"Logged "+sourceTime(item.time))+
        (item.note?txt("p",item.note):"")+"</div>";
    }
    return out;
  }
  function build(d) {
    const at=position(d.anchor,d);
    const name=titleFor(d.label,d.title);
    const site=d.profile?.site || (d.source==="simulated"?"Training simulator":"Recorded data");
    const tag=d.profile?.tag || at.metadata.equipment_tag;
    const equipment=[site,tag,d.profile?.name].filter(Boolean).join(" · ");
    const type=d.incident?"Incident #"+d.incident.id:d.label==="REFERENCE"?"Review point":"Source alarm";
    const latest=d.incident?[d.incident.status,d.incident.outcome].filter(Boolean).join(" · "):"";
    const range=seconds(d.coverage.first)+" to "+seconds(d.coverage.last);
    const assessment=d.assessment.basis==="recorded_only"?"Evidence only. The detector did not run.":
      at.findings.length?"Detector at "+seconds(d.anchor)+" · "+at.findings.map(describe).join(" / ")+". Verify the cause independently.":
      "No detector rule fired at "+seconds(d.anchor)+". The cause is unresolved.";
    const meta='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+
      '<meta http-equiv="Content-Security-Policy" content="default-src &#39;none&#39;; style-src &#39;unsafe-inline&#39;">'+
      txt("title",[tag,type,name].filter(Boolean).join(" · "))+"<style>"+css+"</style></head>";
    const head='<body><article><header><strong>Fault or Attack</strong><span>Investigation handoff</span></header>'+
      txt("p",equipment,"eyebrow")+txt("h1",name)+txt("p",[type,seconds(d.anchor),stamp(at),latest].filter(Boolean).join(" · "))+
      txt("p",assessment,"scope")+(d.profile?.resumed?txt("p","Progress restored from "+sourceTime(d.profile.resumed.saved_at)+
        ". Verify imported operator entries with the original records.","sub"):"");
    const evidence=txt("h2","Evidence and follow-up")+facts(d,at)+txt("h2","Selected readings · "+range)+
      motorStrip(d)+evidenceTable(d)+txt("p","Times count from the first row at 1 s. Events on the same row may have occurred in either order. A dash means unavailable.","sub");
    const footer='<footer><div>'+txt("p","Captured "+sourceTime(d.captured_at)+" · "+d.coverage.state+" window · Revision "+d.revision)+
      txt("p","Review "+d.id)+(d.profile?.recording_sha256?
      "<p>Source CSV SHA-256 · "+txt("code",d.profile.recording_sha256)+"</p>":"")+
      "</div></footer></article></body></html>";
    return meta+head+evidence+notes(d)+footer;
  }
  let snapshot="", filename="";
  const modal=$("handoff"), frame=$("handoff-page");
  $("open-handoff").hidden=false;
  $("open-handoff").onclick=()=>{
    if (!review?.samples) return;
    const d=review;
    const unsaved=!$("review-log").hidden && ($("note").value.trim() || $("outcome").value);
    const changed=$("refresh").textContent!=="Refresh";
    const hint=unsaved ? "Unsaved observations or outcomes are excluded." :
      changed ? "This snapshot may be out of date. Refresh the case for the latest record." :
      "Includes saved notes. The HTML file opens offline.";
    set("handoff-status",hint);
    $("handoff-status").classList.toggle("caution",!!unsaved || changed);
    filename=(d.profile?.tag?d.profile.tag+"-":"")+"handoff-"+d.anchor+"s-"+d.id.slice(0,8)+"-r"+d.revision+".html";
    snapshot=build(d);
    $("print-handoff").disabled=true;
    frame.onload=()=>{$("print-handoff").disabled=false;};
    frame.srcdoc=snapshot;
    modal.showModal();
  };
  $("save-handoff").onclick=()=>{
    const a=document.createElement("a");
    a.href=URL.createObjectURL(new Blob([snapshot],{type:"text/html;charset=utf-8"}));
    a.download=filename;
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),30000);
  };
  $("print-handoff").onclick=()=>frame.contentWindow.print();
  modal.addEventListener("close",()=>{
    frame.onload=null;
    frame.removeAttribute("srcdoc");
    snapshot="";
  });
})();
