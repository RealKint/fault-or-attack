"use strict";
// Grafana-style state timelines. A cell represents one recorded sample.
// Empty cells are unknown. No interpolation between digital states.
(() => {
  let levelOnly=false;
  let lastReview=null;
  const el=$("chart");
  const mode=$("chart-mode");
  mode.onclick=e=>{
    const b=e.target.closest("[data-trace]");
    if (!b) return;
    levelOnly=b.dataset.trace==="level";
    plot(+$("cursor").value);
  };
  function lanes(rows) {
    const data=[];
    const add=(label,read,kind,color="#165d8c",showQuiet=false)=>{
      const values=rows.map(read);
      if (values.some(v=>showQuiet?v!=null:!!v)) data.push({label,values,kind,color});
    };
    add("Command",s=>s.pump_cmd,"state","#0068ac",true);
    add("Feedback",s=>s.pump_feedback,"state","#04785e",true);
    add("Lag ≥ 1 s",s=>s.pump_feedback==null || s.metadata.feedback_age_ms==null ?
      null : s.metadata.feedback_age_ms>=1000,"event","#a05c00");
    add("Writes",s=>s.unknown_writes,"event","#973c20");
    add("Device",s=>s.new_devices,"event","#655395");
    add("Work order",s=>s.work_order,"state","#47658a");
    add("Bypass",s=>s.bypass,"state","#a05c00");
    if (rows.some(r=>r.power_ok===false)) add("Power",s=>s.power_ok,"state","#47658a",true);
    if (!data.length) {
      add("Access",s=>s.door,"event","#47658a",true);
      add("Tamper",s=>s.tamper,"event","#a05c00",true);
    }
    if (!rows.some(s=>s.sensor!=null || s.sensor_b!=null)) {
      if (!data.length) {
        for (const [key,label] of [["power_ok","Power"],["switch_high","High level"],["switch_low","Low level"],
          ["gas_alarm","Gas alarm"],["seal_open","Seal open"],["seal_cmd","Seal cmd"],["work_order","Work order"],
          ["bypass","Bypass"],["it_alert","IT alert"],["probe","Probe"]]) {
          add(label,s=>s[key],"state","#47658a",true);
        }
      }
      if (!data.length) {
        for (const [key,name] of [["packets","Packets/s"],["outflow","Outflow"],["valve_cmd","Valve cmd"],
          ["valve_pos","Valve pos"],["bund","Bund"],["interface","Interface"],["wall","Wall"],
          ["unknown_writes","Writes"],["new_devices","Devices"]]) {
          add(name,s=>s[key],"number","#0068ac",true);
        }
      }
      if (!data.length) add("Alarm log",s=>(s.metadata.source_alarm||s.metadata.alarm_code)?1:0,"event","#973c20");
    }
    return data;
  }
  function runs(values,fn) {
    for (let start=0;start<values.length;) {
      let end=start+1;
      while (end<values.length && values[end]===values[start]) end++;
      fn(values[start],start,end);
      start=end;
    }
  }
  const rect=(x,y,w,h,fill)=>'<rect x="'+x+'" y="'+y+'" width="'+Math.max(0,w)+'" height="'+h+'" fill="'+fill+'"/>';
  const line=(x,y,x2,y2,stroke,width=1,dash="")=>'<line x1="'+x+'" y1="'+y+'" x2="'+x2+'" y2="'+y2+'" stroke="'+stroke+'" stroke-width="'+width+'" stroke-dasharray="'+dash+'"/>';
  const label=(x,y,text,css="time-tick",anchor="start")=>'<text class="'+css+'" x="'+x+'" y="'+y+'" text-anchor="'+anchor+'">'+esc(text)+'</text>';
  function render(i,tracks,level) {
    const compact=el.clientWidth<440, w=el.clientWidth;
    const gap=compact?86:100, end=w-(compact?12:21), n=chart.length;
    const interval=(end-gap)/n;
    const x=j=>gap+interval*(j+.5);
    const edge=j=>gap+interval*j;
    const ref=review?.label==="REFERENCE";
    el.style.setProperty("--trace-height",((level?118:24)+tracks.length*(level?26:40)+34)+"px");
    const h=el.clientHeight;
    const laneH=level?26:(h-44)/tracks.length;
    const top=level?h-27-laneH*tracks.length:17;
    const bottom=top+laneH*tracks.length;
    const selected=x(i);
    const missing=tracks.some(track=>track.values.some(v=>v==null));
    const differs=chart.map(s=>s.pump_cmd!=null && s.pump_feedback!=null && s.pump_cmd!==s.pump_feedback);
    $("trace-mismatch").hidden=!differs.some(Boolean);
    $("trace-missing").hidden=!missing;
    $("trace-anchor").hidden=!review;
    if (review) set("trace-anchor","▼ "+(ref?"Point ":"Alarm ")+seconds(review.anchor));
    $("mark").hidden=true;
    $("truth").hidden=true;
    const anchorIndex=review?review.anchor-chart[0].t:0;
    let svg='<defs><pattern id="no-sample" width="6" height="6" patternUnits="userSpaceOnUse"><rect width="6" height="6" fill="#f3f6f8"/><path d="M0 6L6 0" stroke="#a3b3c1"/></pattern></defs>';
    const start=level?13:top;
    const ticks=Math.min(n,Math.max(2,Math.floor((end-gap)/57)+1));
    for(let j=0;j<ticks;j++){
      const k=Math.round(j*(n-1)/Math.max(ticks-1,1));
      svg+=line(x(k),start,x(k),bottom,"#e0e7ed")+label(x(k),h-9,chart[k].t+"s","time-tick",j===ticks-1&&n>1?"end":"middle");
    }
    const circles=[];
    if(level) {
      const y=v=>top-14-(top-28)*v/100;
      for (const v of (top<125?[0,50,100]:[0,25,50,75,100])) {
        svg+=line(gap,y(v),end,y(v),"#dce4ec")+label(gap-8,y(v)+4,v+"%","time-tick","end");
      }
      for(const [key,color,dash] of [["sensor","#006bb6",""],["sensor_b","#00826f","5 3"]]){
        let d="",pen=false;
        chart.forEach((s,j)=>{
          if (s[key]==null) {pen=false;return;}
          d+=(pen?"L":"M")+x(j).toFixed(2)+" "+y(s[key]).toFixed(2);
          if (!pen && chart[j+1]?.[key]==null) d+="l.1 0";
          pen=true;
        });
        if(d) svg+='<path d="'+d+'" fill="none" stroke="'+color+'" stroke-width="2.15" stroke-linecap="round" stroke-dasharray="'+dash+'"/>';
        if (chart[i][key]!=null) circles.push([y(chart[i][key]),color]);
      }
    }
    for (let r=0;r<tracks.length;r++) {
      const {label:name,values,kind,color}=tracks[r];
      const base=top+r*laneH, mid=base+laneH/2, high=base+5, low=base+laneH-5;
      const pump=name==="Command" || name==="Feedback";
      svg+=line(9,base,w-10,base,"#d7e0e8")+label(9,mid+4,name,"track-label");
      if (kind==="state") {
        svg+=label(gap-5,high+3,"1","state","end")+label(gap-5,low+3,"0","state","end");
      } else if (kind==="number") {
        const max=Math.max(...values.map(v=>v??0));
        const y=v=>max===0?low:low-(v/max)*(low-high);
        svg+=line(gap,low,end,low,"#bfcfda");
        svg+=label(9,mid+17,"0–"+Number(max.toPrecision(4)),"state");
        let d="", pen=false;
        values.forEach((v,j)=>{
          if (v==null) {pen=false;return;}
          d+=(pen?"L":"M")+x(j).toFixed(2)+" "+y(v).toFixed(2);
          if (!pen && values[j+1]==null) d+="l.1 0";
          pen=true;
        });
        if (d) svg+='<path d="'+d+'" fill="none" stroke="'+color+'" stroke-width="2" stroke-linecap="round"/>';
        if (values[i]!=null) circles.push([y(values[i]),color]);
      } else svg+=line(gap,mid,end,mid,"#bfcfda");
      runs(values,(v,a,b)=>{
        if (v==null) {
          svg+=rect(edge(a),base+1,edge(b)-edge(a),laneH-2,"url(#no-sample)");
          return;
        }
        if (kind==="state" && v) svg+=rect(edge(a),high,edge(b)-edge(a),low-high,color+"22");
      });
      if (pump) runs(differs,(v,a,b)=>{
        if (v) svg+=rect(edge(a),base+1,Math.max(1,edge(b)-edge(a)),laneH-2,"#ffe5a6");
      });
      if (kind==="state") {
        runs(values,(v,a,b)=>{
          if (v==null) return;
          const y=v?high:low;
          svg+=line(edge(a),y,edge(b),y,color,2.2);
          if (a>0 && values[a-1]!=null) svg+=line(edge(a),high,edge(a),low,color,1.6);
        });
        if (values[i]!=null) circles.push([values[i]?high:low,color]);
      } else if (kind==="event") {
        values.forEach((v,j)=>{
          if (v) {
            const bar=Math.min(8,Math.max(1.5,interval*.68));
            svg+=rect(x(j)-bar/2,mid-6,bar,12,color);
          }
        });
      }
    }
    const anchor=x(anchorIndex);
    svg+=line(gap,bottom,end,bottom,"#c6d3de");
    if (review) svg+=line(anchor,start,anchor,bottom,"#9c4428",1.3,"4 3")+
      '<path d="M'+(anchor-4)+' '+(start-4)+'h8l-4 6Z" fill="#9c4428"/>';
    svg+=line(selected,start,selected,bottom,"#103455",1.3);
    for (const [y,color] of circles) svg+='<circle cx="'+selected+'" cy="'+y+'" r="3.5" stroke="#153452" fill="'+color+'"/>';
    el.setAttribute("aria-label","Signal history at "+seconds(chart[i].t)+". "+tracks.map(t=>t.label+" "+
      (t.values[i]==null?"unavailable":typeof t.values[i]==="boolean"?(t.values[i]?"on":"off"):t.values[i])).join(". "));
    html("chart",svg);
    el._indexAt=offset=>Math.floor((offset-gap)/interval);
  }
  window.drawSignalHistory=i=>{
    if(lastReview!==active) {lastReview=active;levelOnly=false;}
    const a=chart.some(s=>s.sensor!=null), b=chart.some(s=>s.sensor_b!=null);
    const tracks=review?.samples || !(a || b) ? lanes(chart) : [];
    const combined=tracks.length>0 && (!(a || b) || !levelOnly);
    mode.hidden=!(tracks.length && (a||b));
    for(const btn of mode.children) btn.setAttribute("aria-pressed",btn.dataset.trace===(combined?"combined":"level"));
    set("history-title",combined ? "Signal history" : a||b?"Level history":"Recorded signals");
    $("level-a").hidden=!a;
    $("level-b").hidden=!b;
    $("trace-anchor").hidden=$("trace-missing").hidden=$("trace-mismatch").hidden=true;
    el.classList.toggle("traces",combined);
    el._indexAt=null;
    if (combined) render(i,tracks,a||b);
    else if (!a && !b) {
      $("mark").hidden=$("truth").hidden=true;
      el.setAttribute("aria-label","No plottable readings in this window");
      html("chart",label(el.clientWidth/2,el.clientHeight/2,"No plottable readings in this window","time-tick","middle"));
      return true;
    } else el.setAttribute("aria-label","Tank levels by console second");
    return combined;
  };
})();
