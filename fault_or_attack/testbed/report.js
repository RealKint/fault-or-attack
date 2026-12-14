"use strict";
const $=id=>document.getElementById(id);
const text=(id,s)=>{$(id).textContent=s;};
const data=JSON.parse($("dataset").textContent);
document.querySelector("header a").onclick=()=>{$("method").open=true;};
const num=x=>x.toLocaleString("en-US"), percent=(v,n)=>(100*v/n).toFixed(1)+"%";
const label=x=>x[0].toUpperCase()+x.slice(1);
const pairs=[
  [["P1_LIT01","Level","mm"],["P1_B3004","Level setpoint","mm"]],
  [["P1_FT03Z","Outflow","L/h"],["P1_B3005","Outflow setpoint","L/h"]],
  [["P1_LCV01D","Level valve command","%"],["P1_LCV01Z","Level valve position","%"]],
  [["P1_FCV03D","Outflow valve command","%"],["P1_FCV03Z","Outflow valve position","%"]]
];
const colours=["#0067ad","#00745c"];
const categories={tank:"Tank",other:"Other",false:"False alarms"};
const inRanges=(ranges,i)=>ranges.some(([a,b])=>a<=i && i<=b);
const format=(v,unit)=>v.toFixed(2)+" "+unit;
const late=c=>c.first!=null && c.first>c.end;
let policy=data.policies[0], category="tank", current=null, signals=null, pair=pairs[2], idx=0, full=true;
const isFalse=()=>current.scope==="false";
const flagNames=i=>Object.keys(signals.flags).filter(k=>!(policy.trial && k===data.setpoint) && inRanges(signals.flags[k],i));
const stamp=i=>new Date(Date.parse(signals.time.replace(" ","T")+"Z")+1000*i).toISOString().slice(0,19).replace("T"," ");
const local=i=>stamp(i).slice(11);
const counts=p=>[p.tank_hits+" / "+p.tank,p.hits+" / "+p.events,String(p.false),
  percent(p.active,p.normal)+" · "+num(p.active)+" s"];
function scores() {
  const headings=["Tank hits","All hits","False episodes","Time flagged"];
  $("scores").innerHTML=data.policies.map((p,i)=>
    '<tr data-mode="'+i+'" class="'+(policy===p?"active":"")+'"><td><button aria-pressed="'+(policy===p)+'">'+
    (p.trial?"Setpoint as context":"Original checks")+'</button><small>'+(p.trial?"Exploratory":"Baseline")+'</small></td>'+
    counts(p).map((v,k)=>'<td data-name="'+headings[k]+'">'+v+"</td>").join("")+"</tr>").join("");
  const [base,trial]=data.policies;
  text("tradeoff","Treating an unfamiliar setpoint as context cuts flagged time on these files. One long episode splits into two shorter ones, so false alarm starts rise from "+base.false+" to "+trial.false+". We tested this change on the same files that suggested it.");
  text("strict","With this policy, "+policy.during+" of "+policy.tank+" tank events had a flag before or at the labelled end. A new alarm episode started inside the scoring window for "+policy.new+" of the "+policy.tank+".");
  const counted=policy.cases.filter(c=>c.scope==="false").reduce((a,b)=>a+b.normal_active,0);
  text("burden","For this policy, "+num(policy.active)+" of "+num(policy.normal)+" eligible seconds ("+(policy.normal/3600).toFixed(2)+" hours) had a flag. Of those, "+num(counted)+" belonged to episodes starting in eligible time and "+num(policy.active-counted)+" to earlier episodes.");
}
function result(c) {
  if (c.scope==="false") return num(c.active)+" s active";
  if (c.first!=null) return "Flag at +"+(c.first-c.start)+" s";
  return c.scope==="tank"?"Missed":"No flag";
}
function group(c) {
  return c.scope==="false"?"warn":c.scope==="other"?"sub":c.first==null?"warn":"good";
}
function queue() {
  const cases=policy.cases.filter(c=>c.scope===category);
  text("case-count",cases.length+" events");
  $("filters").innerHTML=Object.entries(categories).map(([name,title])=>
    '<button data-scope="'+name+'" aria-pressed="'+(category===name)+'">'+title+
    " "+policy.cases.filter(c=>c.scope===name).length+"</button>").join("");
  $("queue").innerHTML=cases.map(c=>
    '<button data-id="'+c.id+'" aria-pressed="'+(c===current)+'"><span class="line"><b class="num">'+c.id+
    '</b><b class="'+group(c)+'">'+result(c)+'</b></span>'+
    (c.scope==="false"?"Episode lasting "+num(c.end-c.start+1)+" s":c.target)+
    '<small>'+c.file+'.csv · '+c.from+"</small></button>").join("");
}
function openCase(c) {
  current=c;
  signals=data.windows[c.key];
  category=c.scope;
  full=true;
  const other=c.scope==="other", noFlag=c.first==null;
  text("case-clock",c.file+".csv · "+c.from+" to "+(c.from.slice(0,10)===c.to.slice(0,10)?c.to.slice(11):c.to));
  text("case-name",c.id+" · "+c.target);
  $("case-result").className=group(c);
  if (isFalse()) {
    text("case-result",num(c.active)+" seconds flagged over a "+num(c.end-c.start+1)+"-second episode.");
    text("case-context","Active checks · "+c.checks.map(label).join(", ")+". The dataset has no attack label at the start of this episode.");
  } else {
    const detection=noFlag ? (other?"No flag from the tank checks.":"Missed · No flag during this event or the following minute.") :
      "First flag "+(c.first-c.start)+" s after onset"+(late(c)?" · after the labelled end.":" · during the labelled event.");
    text("case-result",detection);
    text("case-context",other?"The labelled target is outside the return tank’s level and outflow loops. It still counts in the overall total.":
      noFlag?"This labelled event is in scope. The absence of an alarm does not rule it out.":
      "Checks that fired in the scoring window · "+c.checks.map(label).join(", ")+".");
  }
  const index=isFalse()?(c.checks.includes(data.setpoint)?1:c.checks.some(s=>s.includes("outflow"))?3:2):
    c.target.includes("P1_FCV")?3:c.target.includes("P1_LCV")?2:c.target.includes("P1_B3005")?1:0;
  pair=pairs[index];$("measure").selectedIndex=index;
  $("first").hidden=noFlag || isFalse();
  text("start",isFalse()?"Episode start":"Event start");
  $("time").max=signals.signals.P1_LIT01.length-1;
  $("zoom").hidden=+$("time").max<240;
  queue();
  choose((c.first??c.start)-signals.offset);
}
function visibleRange() {
  const max=+$("time").max;
  if (full) return [0,max];
  const from=Math.max(0,Math.min(max-120,idx-60));
  return [from,from+120];
}
function choose(i) {
  idx=Math.max(0,Math.min(+$("time").max,Math.round(i)));
  $("time").value=idx;
  $("prev").disabled=idx===0;
  $("next").disabled=idx===+$("time").max;
  text("stamp",stamp(idx));
  $("time").setAttribute("aria-valuetext",stamp(idx));
  const row=signals.offset+idx;
  const inside=!isFalse() && row>=current.start && row<=current.end;
  const active=flagNames(idx);
  const status=inside?"Labelled event":inRanges(signals.excluded,idx)?"Excluded from normal time":"Outside event and recovery";
  text("selection",status+" · "+(active.length?"Active · "+active.map(label).join(", "):"No active flag"));
  $("values").innerHTML=pairs.flat().map(([key,name,unit])=>
    '<tr><td>'+name+' <span class="num">'+key+"</span></td><td>"+format(signals.signals[key][idx],unit)+"</td></tr>").join("");
  $("checks").innerHTML=Object.entries(signals.flags).map(([check,ranges])=>{
    const on=inRanges(ranges,idx), context=policy.trial && check===data.setpoint;
    const state=on?(context?"Context":"Flagged"):(context?"Context only":"No flag");
    return '<tr data-active="'+(on && !context)+'"><td>'+label(check)+'</td><td>'+state+"</td></tr>";
  }).join("");
  text("zoom",full?"Zoom 2 min":"Full window");
  draw();
}
const canvas=$("trace");
let pixelToIndex=()=>0;
function draw(){
  if (!signals || !canvas.clientWidth) return;
  const w=canvas.clientWidth,h=canvas.clientHeight,ratio=Math.min(3,window.devicePixelRatio||1);
  canvas.width=Math.round(w*ratio); canvas.height=Math.round(h*ratio);
  const ctx=canvas.getContext("2d");
  ctx.scale(ratio,ratio);
  const [a,b]=visibleRange();
  const l=60,r=w-10,top=14,base=h-48,unit=(r-l)/(b-a+1);
  const x=t=>l+(t-a+.5)*unit;
  // The range follows the selected channels. Each second is still separately addressable.
  const series=pair.map(([key])=>signals.signals[key]);
  let low=Infinity,high=-Infinity;
  for (const values of series) for(let i=a;i<=b;i++){low=Math.min(low,values[i]);high=Math.max(high,values[i]);}
  const pad=Math.max(.05,(high-low)*.08);
  low-=pad;high+=pad;
  const y=v=>base-(v-low)/(high-low)*(base-top);
  const line=(x1,y1,x2,y2,colour,weight=1)=>{
    ctx.beginPath();ctx.strokeStyle=colour;ctx.lineWidth=weight;
    ctx.moveTo(x1,y1);ctx.lineTo(x2,y2);ctx.stroke();
  };
  const block=(s,e,topY,height,colour)=>{
    s=Math.max(a,s);e=Math.min(b,e);
    if (s>e) return;
    ctx.fillStyle=colour;
    ctx.fillRect(x(s)-unit/2,topY,Math.max(1,unit*(e-s+1)),height);
  };
  if (!isFalse()) block(current.start-signals.offset,current.end-signals.offset,top,base-top,"#e0edf8");
  ctx.font="11px Consolas,monospace";ctx.fillStyle="#435d75";ctx.textAlign="right";
  for (let j=0;j<=4;j++) {
    const value=low+(high-low)*j/4, height=y(value);
    line(l,height,r,height,"#cedbe5");
    ctx.fillText(value.toFixed(high-low>30?1:2),l-7,height+4);
  }
  ctx.fillText("Flags",l-7,base+19);
  const n=Math.max(2,Math.floor((r-l)/92)+1);
  for (let k=0;k<n;k++) {
    const i=a+Math.round((b-a)*k/(n-1));
    ctx.textAlign=k===0?"left":k===n-1?"right":"center";
    ctx.fillText(local(i),x(i),h-5);
    line(x(i),top,x(i),base,"#ccdae6",.6);
  }
  block(a,b,base+9,12,"#e9eef2");
  for (const [key,ranges] of Object.entries(signals.flags)) {
    if (policy.trial && key===data.setpoint) continue;
    for (const [s,e] of ranges) block(s,e,base+9,12,"#c07600");
  }
  for(const [j,values] of series.entries()){
    ctx.beginPath();ctx.lineWidth=1.65;ctx.strokeStyle=colours[j];
    ctx.setLineDash(j?[6,3]:[]);
    for(let i=a;i<=b;i++) ctx.lineTo(x(i),y(values[i]));
    ctx.stroke();
    ctx.setLineDash([]);
  }
  line(x(idx),top-4,x(idx),base+24,"#122f4b",1.5);
  for(const [j,values] of series.entries()){
    ctx.beginPath();ctx.fillStyle=colours[j];ctx.strokeStyle="white";
    ctx.arc(x(idx),y(values[idx]),3.5,0,Math.PI*2);ctx.fill();ctx.stroke();
  }
  $("legend").innerHTML=pair.map(([,name,u],j)=>'<span style="--color:'+colours[j]+'">'+name+" ("+u+")</span>").join("")+
    (isFalse()?"":'<span class="block" style="--color:#d2e6f6">Labelled event</span>')+
    '<span class="block" style="--color:#c07600">Any active flag</span>';
  canvas.setAttribute("aria-label",stamp(idx)+" · "+pair.map(([k,n,u])=>n+" "+format(signals.signals[k][idx],u)).join(" · "));
  pixelToIndex=offset=>Math.max(a,Math.min(b,a+Math.floor((offset-l)/unit)));
}
function selectOnChart(e) {
  choose(pixelToIndex(e.clientX-canvas.getBoundingClientRect().left));
}
canvas.onpointerdown=e=>{canvas.setPointerCapture(e.pointerId);selectOnChart(e);};
canvas.onpointermove=e=>{if(e.buttons===1 && full)selectOnChart(e);};
$("time").oninput=e=>choose(+e.target.value);
$("prev").onclick=()=>choose(idx-1);
$("next").onclick=()=>choose(idx+1);
$("first").onclick=()=>choose(current.first-signals.offset);
$("start").onclick=()=>choose(current.start-signals.offset);
$("zoom").onclick=()=>{full=!full;choose(idx);};
$("measure").onchange=e=>{pair=pairs[e.target.selectedIndex];draw();};
$("scores").onclick=e=>{
  const row=e.target.closest("tr[data-mode]");
  if (!row) return;
  policy=data.policies[+row.dataset.mode];
  const same=policy.cases.find(c=>c.scope===category && c.file===current.file && c.start<=current.start && c.end>=current.start);
  scores();openCase(same || policy.cases.find(c=>c.scope===category));
  $("scores").querySelector(".active button").focus({preventScroll:true});
  $("queue").querySelector('[aria-pressed="true"]').scrollIntoView({block:"nearest"});
};
$("filters").onclick=e=>{
  const scope=e.target.closest("button")?.dataset.scope;
  if (!scope) return;
  $("queue").scrollTop=0;
  openCase(policy.cases.find(c=>c.scope===scope));
  $("filters").querySelector('[aria-pressed="true"]').focus({preventScroll:true});
};
$("queue").onclick=e=>{
  const id=e.target.closest("button")?.dataset.id;
  if (!id) return;
  openCase(policy.cases.find(c=>c.id===id));
  $("queue").querySelector('[aria-pressed="true"]').focus({preventScroll:true});
};
$("download").onclick=()=>{
  const fields=["policy","input","sha256","event_id","scope","target","first_sample","last_sample","first_flag","delay_s",
    "new_episode_within_window","active_seconds_in_window","active_during_label_s","checks","grace_s","recovery_s","merge_s","source","licence"];
  const rows=[fields];
  for(const p of data.policies) for(const c of p.cases){
    const w=data.windows[c.key], alarm=c.scope==="false";
    const first=c.first==null?"":new Date(Date.parse(w.time.replace(" ","T")+"Z")+(c.first-w.offset)*1000).toISOString().slice(0,19).replace("T"," ");
    rows.push([p.trial?"Exploratory setpoint as context":"Original",c.file+".csv",data.files[c.file],c.id,c.scope,c.target,
      c.from,c.to,first,alarm || c.first==null?"":c.first-c.start,alarm?"":c.new_alarm!=null,c.active,c.active_during??"",
      c.checks.join(" / "),alarm?"":data.grace,data.recovery,data.merge,
      "Adapted from NSR/ETRI HAI 22.04 https://github.com/icsdataset/hai","CC BY-SA 4.0 https://creativecommons.org/licenses/by-sa/4.0/"]);
  }
  const csv=rows.map(r=>r.map(v=>'"'+String(v).replaceAll('"','""')+'"').join(",")).join("\r\n")+"\r\n";
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([csv],{type:"text/csv;charset=utf-8"}));
  a.download="HAI-22.04-event-scores.csv";a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
};
$("digests").innerHTML=Object.entries(data.files).map(([k,v])=>"<b>"+k+".csv</b><code>"+v+"</code>").join("");
window.addEventListener("resize",draw);
scores();
openCase(policy.cases.find(c=>c.scope==="tank"));
