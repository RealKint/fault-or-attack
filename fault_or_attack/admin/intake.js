"use strict";
(() => {
  const fields={
    tick:"Source tick (seconds)",timestamp:"Source timestamp",equipment_tag:"Equipment tag",
    sensor:"Level A (%)",sensor_b:"Level B (%)",pump_cmd:"Pump command",pump_feedback:"Motor feedback",
    power_ok:"Power available",outflow:"Outflow (% level/s)",alarm_code:"Alarm code",source_alarm:"Source alarm",
    alarm_state:"Alarm state",feedback_measured_ms:"Feedback measured (ms)",feedback_received_ms:"Feedback received (ms)",
    feedback_clock_shared:"Shared feedback clock",packets:"Packets / s",unknown_writes:"Outside writes",new_devices:"New devices",
    work_order:"Work order",bypass:"Overfill trip bypass",switch_high:"High switch",switch_low:"Low switch",
    valve_cmd:"Valve command (%)",valve_pos:"Valve position (%)",door:"Access",tamper:"Tamper switch",
    seal_cmd:"Seal command",seal_open:"Seal open",probe:"Probe",gas_alarm:"Gas alarm",bund:"Bund",
    interface:"Water interface (%)",wall:"Wall (%)",it_alert:"IT alert"
  };
  const aliases={
    "asset":"equipment_tag","level (%)":"sensor","start request":"pump_cmd","motor running":"pump_feedback",
    "power ok":"power_ok","trip code":"alarm_code","alarm text":"source_alarm","alarm state":"alarm_state",
    "measured (ms)":"feedback_measured_ms","received (ms)":"feedback_received_ms","shared clock":"feedback_clock_shared"
  };
  const settings={
    pump_flow:"Pump inflow (% level/s)",demand:"Normal outflow (% level/s)",sensor_noise:"Sensor noise (± % level)",
    normal_packets:"Normal packets / s",low_alarm:"Low alarm (%)",high_alarm:"High alarm (%)"
  };
  const keys=Object.keys(fields);
  const screens=["file","columns","review"];
  const dialog=$("intake");
  const activeId=recordingBase.split("/").pop();
  let stage=0, busy=false, file=null, headers=null, profile=null, checked=null, resumeFile=null;
  const selects=()=>[...$("intake-mapping").querySelectorAll("select")];
  const mode=()=>dialog.querySelector('[name="analysis"]:checked').value;
  const link=id=>"/records/"+encodeURIComponent(id)+"/";
  const number=n=>n.toLocaleString("en-US");

  function message(text,error=false) {
    set("intake-msg",text);
    $("intake-msg").classList.toggle("error",error);
  }
  function show(i) {
    stage=i;
    screens.forEach((key,n)=>$("intake-"+key).hidden=n!==i);
    dialog.querySelectorAll(".intake-steps li").forEach((item,n)=>{
      if (i===n) item.setAttribute("aria-current","step");
      else item.removeAttribute("aria-current");
    });
    $("intake-next").hidden=$("intake-back").hidden=i===0;
    set("intake-next",i===1?"Check recording":"Open review");
    message(["Your CSV stays on this computer.","Check the matches before continuing.","Recheck the equipment and time range."][i]);
    dialog.querySelector(".intake-body").scrollTop=0;
  }
  async function run(action,msg) {
    if (busy) return;
    busy=true;
    dialog.setAttribute("aria-busy","true");
    dialog.querySelector(".intake-body").inert=true;
    for (const key of ["intake-back","intake-next","close-intake"]) $(key).disabled=true;
    message(msg);
    try { await action(); }
    catch (err) { message(err.message,true); }
    finally {
      busy=false;
      dialog.removeAttribute("aria-busy");
      dialog.querySelector(".intake-body").inert=false;
      for (const key of ["intake-back","intake-next","close-intake"]) $(key).disabled=false;
    }
  }
  async function request(action,meta=null,extra=null) {
    const opt={};
    if (meta) {
      opt.method="POST";
      if (action==="remove") {
        opt.headers={"Content-Type":"application/json"};
        opt.body=JSON.stringify(meta);
      } else {
        opt.headers={"Content-Type":"application/octet-stream"};
        opt.body=new Blob([JSON.stringify(meta)+"\n",extra || "",file]);
      }
    }
    const result=await fetch("/api/local/"+action,opt);
    const data=await result.json().catch(()=>({error:"Cannot read the local console response."}));
    if (!result.ok || data.error) throw Error(data.error || "The local server could not open this recording.");
    return data;
  }
  function mayLeave() {
    saveDraft();
    if (![...drafts.values()].some(d=>d.note?.trim() || d.outcome)) return true;
    return confirm("You have an unsaved observation or outcome. Leave it behind and open another recording?");
  }
  async function list() {
    const {items}=await request("recordings");
    set("recording-list",items.length ? "" : "No temporary recordings yet.");
    $("base-link").hidden=!activeId;
    for (const item of items) {
      const row=document.createElement("div");
      row.className="stored";
      const current=activeId===item.id;
      row.innerHTML='<div><b>'+esc(item.tag+" · "+item.name)+'</b><small>'+esc(item.site)+
        " · "+number(item.rows)+" samples · "+(item.mode==="evidence"?"Evidence only":"Pump detector")+
        ' · '+esc(item.recording_sha256.slice(0,10))+'</small></div>'+
        (current?'<span>Open here</span>':'<a href="'+link(item.id)+'">Open review</a>')+'<button>Remove</button>';
      row.querySelector("button").onclick=()=>{
        if (!confirm("Remove the temporary review for "+item.site+" · "+item.tag+"? Its notes and cases will be lost. The original CSV stays on disk.")) return;
        run(async()=>{
          await request("remove",{id:item.id,session:item.session,log_version:item.log_version});
          if (current) { location.replace("/"); return; }
          await list();
          message("Temporary review removed.");
        },"Removing review…");
      };
      $("recording-list").append(row);
    }
  }
  function suggest(header, first) {
    const key=header.trim().toLowerCase();
    if (keys.includes(key)) return key;
    if (Object.hasOwn(aliases,key)) return aliases[key];
    if (key==="time" && /^\d{4}-\d\d-\d\d[ T]/.test(first)) return "timestamp";
    return keys.find(k=>fields[k].toLowerCase()===key) || "";
  }
  function mappingStatus() {
    const inputs=selects();
    const selected=inputs.filter(x=>x.value);
    const seen=new Set();
    for (const input of inputs) {
      input.classList.toggle("ignored",!input.value);
      const repeated=input.value && selected.filter(x=>x.value===input.value).length>1;
      input.setAttribute("aria-invalid",repeated?"true":"false");
      if (input.value) seen.add(input.value);
    }
    const bad=selected.length!==seen.size;
    set("map-count",bad?"Some signals are mapped twice":selected.length+" matched · "+(inputs.length-selected.length)+" ignored");
    $("map-count").classList.toggle("amber",bad);
    return !bad;
  }
  function analysisMode() {
    const only=mode()==="evidence";
    $("intake-settings").hidden=only;
    set("mode-hint",only?"Review recorded events without running the detector.":
      "Use verified settings. Flow is the change in tank level in percentage points per second.");
  }
  async function inspect(data,name,sample) {
    if (!data.size || data.size>4*1024*1024) throw Error("Choose a nonempty CSV up to 4 MiB.");
    resumeFile=null;
    file=data;
    headers=await request("inspect",{});
    set("csv-filename",name);
    const options=Object.entries(fields).map(([key,label])=>'<option value="'+key+'">'+esc(label)+'</option>').join("");
    $("intake-mapping").innerHTML=headers.headers.map((h,i)=>{
      const first=esc(headers.first[i]||"—");
      return '<tr><td data-value="'+first+'">'+esc(h)+'</td><td>'+first+'</td><td><select aria-label="Use '+esc(h)+
        ' as"><option value="">Ignore</option>'+options+'</select></td></tr>';
    }).join("");
    const inputs=selects();
    inputs.forEach((select,i)=>select.value=suggest(headers.headers[i],headers.first[i]));
    const tagIndex=inputs.findIndex(x=>x.value==="equipment_tag");
    $("intake-site").value=sample?"Workshop · Simulation":"";
    $("intake-tag").value=tagIndex>=0 ? headers.first[tagIndex].trim() : "";
    $("intake-name").value=sample?"Utility pump":"";
    dialog.querySelector('[name="analysis"][value="evidence"]').checked=true;
    $("intake-settings").innerHTML=Object.entries(settings).map(([key,label])=>'<label>'+esc(label)+
      '<input type="number" min="0" step="'+(key==="normal_packets"?"1":"any")+'" id="cfg-'+key+'" autocomplete="off"></label>').join("");
    analysisMode();
    mappingStatus();
    show(1);
  }
  function settingsForCheck() {
    const site=$("intake-site").value.trim(), name=$("intake-name").value.trim(), tag=$("intake-tag").value.trim();
    if (!site || !tag || !name) throw Error("Enter a site, equipment tag and equipment name.");
    if (!mappingStatus()) throw Error("Use each signal once. Check the highlighted rows.");
    const columns={};
    selects().forEach((s,i)=>{ if(s.value) columns[s.value]=headers.headers[i]; });
    if (!columns.tick && !columns.timestamp) throw Error("Match a source timestamp or a tick column.");
    const p={site,name,tag,mode:mode(),columns};
    if (p.mode==="detector") {
      if (!columns.sensor) throw Error("Match Level A in percent for the on/off pump detector.");
      p.settings={};
      for (const [key,label] of Object.entries(settings)) {
        const field=$("cfg-"+key);
        if (!field.value || !field.checkValidity() || !Number.isFinite(field.valueAsNumber)) throw Error("Check the value for "+label+".");
        p.settings[key]=field.valueAsNumber;
      }
    }
    return p;
  }
  function displayCheck() {
    const c=checked, evidence=profile.mode==="evidence";
    const range=c.times[0] ? c.times.map(sourceTime).join(" to ") : "Source ticks "+c.ticks.join("–");
    set("ready-title",profile.site+" · "+profile.tag+" · "+profile.name);
    set("ready-range",number(c.rows)+" samples · "+range);
    const plural=(n,label)=>number(n)+" "+label+(n===1?"":"s");
    const observations=[];
    if (c.present.source_alarm || c.present.alarm_code) observations.push(plural(c.source_alarms,"source alarm"));
    if (c.compared_samples) observations.push(plural(c.mismatch_samples,"mismatch sample"));
    if (c.present.unknown_writes) observations.push(plural(c.write_samples,"sample") + " with outside writes");
    $("ready-summary").innerHTML="<strong>"+(observations.join(" · ")||"No source alarms or comparisons available")+
      "</strong><p>"+(evidence?"Evidence only. The detector will stay off.":"On/off pump detector. Check the settings against the equipment record.")+"</p>";
    const coverage=[
      ["Tank level","Level A",c.present.sensor],
      ["Command and feedback","Both signals on the same row",c.compared_samples],
      ["Feedback timing","Measured and received on a shared clock",c.feedback_ages],
      ["Outside writes","Including recorded zero counts",c.present.unknown_writes],
      ["Work context","Work order flag",c.present.work_order]
    ];
    $("coverage-table").innerHTML=coverage.map(([title,hint,count])=>"<tr><td>"+title+"</td><td>"+hint+
      '</td><td class="'+(count===c.rows?"":"amber")+'">'+(count?number(count)+" / "+number(c.rows):"Unavailable")+"</td></tr>").join("");
    $("column-details").open=false;
    const rows=Object.entries(profile.columns).map(([signal,col])=>'<tr><td>'+esc(col)+'</td><td>'+esc(fields[signal])+
      '</td><td>'+number(c.present[signal])+" / "+number(c.rows)+"</td></tr>");
    $("column-stats").innerHTML='<table>'+rows.join("")+'</table>'+(c.ignored.length?'<p>Ignored · '+esc(c.ignored.join(", "))+'</p>':"")+
      '<p class="sub">Recording SHA-256 · '+esc(c.recording_sha256)+'</p>';
    $("review-focus").value="auto";
    $("review-focus").options[0].textContent=c.source_alarms?"Latest source alarm":evidence?"Last sample":"Latest finding or last sample";
    $("focus-number").max=c.rows;
    $("focus-number").value=c.rows;
    updateFocus();
    show(2);
    $("resume-info").hidden=!c.progress;
    $("review-focus").closest(".focus-row").hidden=$("focus-hint").hidden=!!c.progress;
    if (c.progress) {
      const p=c.progress;
      set("resume-info","Original CSV matches · "+plural(p.points,"review point")+" · "+plural(p.observations,"observation")+
        " · "+plural(p.actions,"incident update")+". Saved "+sourceTime(p.saved_at)+
        ". Verify the sender. The file cannot authenticate operator names or decisions.");
      set("intake-next","Resume review");
      message("This creates a separate review. Back returns to the column settings.");
    }
  }
  function updateFocus() {
    const manual=$("review-focus").value==="second";
    $("focus-field").hidden=!manual;
    set("focus-hint",manual?"Row 1 is the first console second. A review point adds no alarm.":
      "Each review includes up to 120 seconds before the event and 60 seconds after it.");
  }
  async function loadPlan(plan) {
    if (!plan.size || plan.size>1024*1024) throw Error("Choose a profile or progress file up to 1 MiB.");
    const reply=await request("match",{size:plan.size},plan);
    const p=reply.profile;
    const mapped=Object.entries(p.columns);
    selects().forEach((select,i)=>select.value=mapped.find(([,h])=>h===headers.headers[i])?.[0] || "");
    for(const key of ["site","tag","name"]) $("intake-"+key).value=p[key];
    dialog.querySelector('[name="analysis"][value="'+p.mode+'"]').checked=true;
    for (const key of Object.keys(settings)) $("cfg-"+key).value=p.settings?.[key]??"";
    mappingStatus();
    analysisMode();
    if (!reply.progress) {
      resumeFile=null;
      message("Profile applied. Check the equipment, settings and ignored columns.");
      return;
    }
    resumeFile=plan;
    checked={...reply.summary,check:reply.check,progress:reply.progress};
    profile=p;
    displayCheck();
  }
  $("use-plan").onclick=()=>$("plan-file").click();
  $("plan-file").onchange=e=>{
    const plan=e.target.files[0];
    e.target.value="";
    if (plan) run(()=>loadPlan(plan),"Checking the saved file against this CSV…");
  };
  function showSave() {
    if (!S?.profile || offline) return toast("Reconnect to this recording before saving.");
    if ($("note-btn").disabled) return toast("Wait for the incident update to finish.");
    saveDraft();
    const draft=[...drafts.entries()].some(([key,d])=>key.startsWith(session+"/") && (d.note?.trim() || d.outcome));
    set("save-work-title",S.profile.tag+" · Save for later");
    set("save-msg",draft?"Draft notes and unsubmitted outcomes are excluded. Save them in the case first.":"These files stay on your computer unless you share them.");
    $("save-msg").classList.toggle("amber",draft);
    $("save-work").showModal();
  }
  async function savePlan(work) {
    const tag=S.profile.tag;
    const url=apiUrl(work?"/api/progress.json":"/api/profile.json")+"?session="+encodeURIComponent(session)+
      (work && review?.samples?"&review="+encodeURIComponent(active):"");
    const buttons=[$("save-progress"),$("save-preset")];
    buttons.forEach(b=>b.disabled=true);
    try {
      const response=await fetch(url);
      if (!response.ok) throw Error((await response.json()).error || "Unable to save this file.");
      const blob=await response.blob();
      const a=document.createElement("a");
      a.download=tag+(work?"-progress.json":"-profile.json");
      a.href=URL.createObjectURL(blob); a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000);
      set("save-msg",a.download+" sent to your browser’s downloads.");
      $("save-msg").classList.remove("amber");
    } catch (err) {
      set("save-msg",err.message);
      $("save-msg").classList.add("amber");
    } finally {buttons.forEach(b=>b.disabled=false);}
  }
  for(const id of ["open-save","profile-save","settings-save"]) {
    $(id).hidden=false;
    $(id).onclick=showSave;
  }
  $("close-save").onclick=()=>$("save-work").close();
  $("save-progress").onclick=()=>savePlan(true);
  $("save-preset").onclick=()=>savePlan(false);
  $("open-recording").hidden=false;
  $("open-recording").onclick=()=>{
    show(0);
    dialog.showModal();
    run(async()=>{await list();message("Your CSV stays on this computer.");},"Checking temporary recordings…");
  };
  dialog.addEventListener("cancel",e=>{if (busy) e.preventDefault();});
  dialog.addEventListener("close",()=>{
    resumeFile=file=headers=checked=profile=null;
    set("intake-mapping","");
    set("column-stats","");
    $("csv-file").value="";
  });
  dialog.addEventListener("click",e=>{
    if (e.target.closest('#base-link a,#recording-list a') && !mayLeave()) e.preventDefault();
  });
  $("close-intake").onclick=()=>dialog.close();
  $("choose-csv").onclick=()=>$("csv-file").click();
  $("csv-file").onchange=e=>{
    const data=e.target.files[0];
    e.target.value="";
    if (data) run(()=>inspect(data,data.name,false),"Reading CSV columns…");
  };
  $("try-recording").onclick=()=>run(async()=>{
    const example=await fetch("/example.csv");
    if (!example.ok) throw Error("The example is unavailable.");
    await inspect(await example.blob(),"Simulated pump trip.csv",true);
  },"Loading the simulated export…");
  $("intake-mapping").onchange=e=>{
    if (e.target.value==="equipment_tag" && !$("intake-tag").value) {
      $("intake-tag").value=headers.first[selects().indexOf(e.target)].trim();
    }
    mappingStatus();
  };
  dialog.querySelectorAll('[name="analysis"]').forEach(r=>r.onchange=analysisMode);
  $("review-focus").onchange=updateFocus;
  $("intake-back").onclick=()=>{resumeFile=null;show(stage-1);};
  $("intake-next").onclick=()=>run(async()=>{
    if (stage===1) {
      profile=settingsForCheck();
      checked=await request("validate",{profile});
      displayCheck();
      return;
    }
    if (resumeFile) {
      if (!mayLeave()) {message("The current review stayed open.");return;}
      const item=await request("resume",{size:resumeFile.size,check:checked.check},resumeFile);
      location.assign(link(item.id)+(item.review_id?"#"+item.review_id:""));
      return;
    }
    const focus=$("review-focus").value==="second"?$("focus-number").valueAsNumber:null;
    if (focus!==null && (!Number.isInteger(focus) || focus<1 || focus>checked.rows)) {
      throw Error("Choose a console second between 1 and "+checked.rows+".");
    }
    if (!mayLeave()) { message("The current review stayed open."); return; }
    const item=await request("open",{profile,check:checked.check,focus});
    location.assign(link(item.id));
  },stage===1?"Checking every row…":"Preparing the review…");
})();
