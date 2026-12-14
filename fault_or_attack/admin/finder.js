"use strict";
// Match original row clocks as printed. Browser timezone conversion or Date rounding
// would silently change local times, microseconds, or repeated times at an offset change.
(() => {
  const dialog=$("finder"), at=$("find-at"), kind=$("find-kind"), filter=$("find-filter");
  const limit=40;
  let data=null, point=null, changes=[], page=0, busy=false;
  const groups=[
    ["all","All changes",[]],
    ["motor","Motor and delay",["mismatch","agreement","timing"]],
    ["source","Source alarms",["source"]],
    ["network","Writes and devices",["write","device"]],
    ["context","Equipment and work",["context"]],
    ["gaps","Input gaps",["coverage","available"]],
    ["findings","Detector findings",["finding","quiet"]]
  ];
  function message(value,error=false) {
    set("find-message",value);
    $("find-message").classList.toggle("error",error);
  }
  function clock(t,full=false) {
    const stamp=data.timestamps[t-1];
    if (stamp) return full ? sourceTime(stamp) : stamp.slice(11,19);
    return data.first_tick==null ? seconds(t) : "Tick "+(data.first_tick+t-1);
  }
  function inputFor(t) {
    if (kind.value==="second") return String(t);
    if (kind.value==="tick") return String(data.first_tick+t-1);
    const stamp=data.timestamps[t-1];
    return matchingSeconds(stamp.slice(11,19)).length===1 ? stamp.slice(11,19) : stamp;
  }
  function matchingSeconds(s) {
    const matches=[];
    const full=s.replace(/^(\d{4}-\d\d-\d\d) /,"$1T");
    const short=/^\d\d:\d\d:\d\d(?:\.\d{1,6})?$/.test(s);
    data.timestamps.forEach((v,i)=>{
      const same=short ? (s.length===8 ? v.slice(11,19)===s :
        v.slice(11).replace(/(?:Z|[+-]\d\d:\d\d)$/,"")===s) : v.replace(" ","T")===full;
      if (same) matches.push(i+1);
    });
    return matches;
  }
  function validate() {
    const s=at.value.trim();
    let t=null, error="";
    if (kind.value==="time") {
      const hits=matchingSeconds(s);
      if (hits.length>1) error="That time occurs twice. Paste the full timestamp with its UTC offset or select a console second.";
      else if (hits.length===0) error="Enter HH:MM:SS or paste an exact timestamp from the recording.";
      else t=hits[0];
    } else {
      const start=kind.value==="tick" ? data.first_tick : 1;
      const n=Number(s);
      if (!/^\d+$/.test(s) || !Number.isSafeInteger(n) || n<start || n-start>=data.rows)
        error="Enter a whole number from "+start+" to "+(start+data.rows-1)+".";
      else t=n-start+1;
    }
    point=t;
    at.setAttribute("aria-invalid",String(!!error));
    $("find-open").disabled=busy || !point;
    message(error || "Selected · "+seconds(point)+" · "+clock(point,true),!!error);
    for (const b of $("find-items").children) if (b.dataset.second)
      b.setAttribute("aria-pressed",String(+b.dataset.second===point));
  }
  function select(t) {
    at.inputMode=kind.value==="time" ? "text" : "numeric";
    at.placeholder=kind.value==="time"?"HH:MM:SS":"Whole number";
    at.value=inputFor(t);
    validate();
  }
  function renderPage() {
    const start=page*limit, list=changes.slice(start,start+limit);
    $("find-prev").disabled=!page;
    $("find-next").disabled=start+limit>=changes.length;
    set("find-range",changes.length ? (start+1)+"–"+(start+list.length)+" of "+changes.length+" changes" : "No changes");
    $("find-items").innerHTML=list.map(({text,t})=>
      '<button type="button" data-second="'+t+'" aria-pressed="'+(t===point)+'" title="'+esc(clock(t,true))+'">'+
      '<span class="num">'+esc(clock(t))+'</span><small>'+seconds(t)+'</small><b>'+esc(text)+'</b></button>').join("") ||
      "<p>No changes in this category. Enter a time above to inspect any sample.</p>";
    $("find-items").scrollTop=0;
  }
  function applyFilter() {
    const selected=groups.find(([value])=>value===filter.value)[2];
    changes=selected.length?data.events.filter(e=>selected.includes(e.kind)):data.events;
    page=0;
    renderPage();
  }
  $("find-time").onclick=async()=>{
    if (busy || !S || offline) return toast("Reconnect to this recording to search it.");
    const id=session;
    busy=true;
    $("find-time").disabled=true;
    try {
      const d=await api("/api/times");
      if (session!==id || d.session!==id) throw Error("Recording changed. Select a time again.");
      data=d;
      set("find-title","Find a time · "+S.profile.tag);
      set("find-period",data.rows+" samples · "+clock(1,true)+" to "+clock(data.rows,true));
      kind.innerHTML=(data.timestamps.length?'<option value="time">Source time</option>':"")+
        (data.first_tick!=null?'<option value="tick">Source tick</option>':"")+
        '<option value="second">Console second</option>';
      filter.innerHTML=groups.filter(([k,,kinds])=>k==="all"||d.events.some(e=>kinds.includes(e.kind)))
        .map(([k,name])=>'<option value="'+k+'">'+name+'</option>').join("");
      busy=false;
      select(selection || review?.anchor || d.rows);
      applyFilter();
      dialog.showModal();
      at.focus(); at.select();
    } catch (err) { toast(err.message); }
    finally { busy=false; $("find-time").disabled=false; }
  };
  $("find-prev").onclick=()=>{page--;renderPage();};
  $("find-next").onclick=()=>{page++;renderPage();};
  $("find-items").onclick=e=>{
    const b=e.target.closest("button[data-second]");
    if (b) select(+b.dataset.second);
  };
  kind.onchange=()=>select(point || review?.anchor || data.rows);
  at.oninput=validate;
  filter.onchange=applyFilter;
  $("find-close").onclick=()=>dialog.close();
  dialog.addEventListener("cancel",e=>{if (busy) e.preventDefault();});
  dialog.addEventListener("close",()=>{ data=null; changes=[]; point=null; });
  $("find-form").onsubmit=async e=>{
    e.preventDefault();
    if (busy || !point || session!==data.session) return;
    const t=point, owner=session;
    busy=true;
    $("find-form").inert=$("find-close").disabled=true;
    try {
      const {id}=await api("/api/points",{session:owner,t});
      const {items}=await api("/api/reviews");
      if (session!==owner || !items.some(item=>item.id===id && item.anchor===t && item.label==="REFERENCE"))
        throw Error("Recording changed. Reload before opening this point.");
      queue=items;
      $("filters").querySelector('[data-filter="all"]').click();
      positions.set(id,t);
      dialog.close();
      await openReview(id);
    } catch (err) { message(err.message,true); }
    finally { busy=false; $("find-form").inert=$("find-close").disabled=false; }
  };
})();
