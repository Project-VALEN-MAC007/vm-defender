/* "พฤติกรรมผู้โจมตี" page: funnel, stages, attackers, per-attacker timeline, Jev vs fallback.
   Data: /api/behavior.json (defender/behavior.py). Uses globals from dashboard.js: $, api, escapeHtml, when. */
(function(){
  const bh={data:null,dataIp:null,ip:null,q:'',onlyTrapped:false,loading:false,again:false};
  const STAGE_ORDER=['recon','discovery','exploit','credential','collection','persistence'];
  const SOURCE={suricata:'Suricata',decision_engine:'Decision Engine',web_decoy:'เว็บลวง',shell_decoy:'Shell ลวง',cowrie:'Cowrie'};
  const num=v=>(v||0).toLocaleString('th-TH');
  const pc=v=>v==null?'-':Math.round(v*100)+'%';
  const dur=s=>{if(s==null)return '-';s=Math.round(s);if(s<60)return s+' วิ';const m=Math.floor(s/60);return m<60?m+' นาที '+(s%60)+' วิ':Math.floor(m/60)+' ชม. '+(m%60)+' นาที'};
  const label=k=>(bh.data&&bh.data.stage_labels&&bh.data.stage_labels[k])||k;
  const chip=k=>`<span class="bh-stage bh-${escapeHtml(k)}">${escapeHtml(label(k))}</span>`;
  const windowValue=()=>($('analytics-window')&&$('analytics-window').value)||'24h';

  async function load(){
    if(!$('behavior')||!$('behavior').classList.contains('active'))return;
    if(bh.loading){bh.again=true;return}
    bh.loading=true;const ip=bh.ip;
    try{
      const data=await api('/api/behavior.json?'+new URLSearchParams({window:windowValue(),...(ip?{ip}:{})}));
      bh.data=data;bh.dataIp=ip;$('bh-error').textContent='';render();
    }catch(e){$('bh-error').textContent='โหลดข้อมูลไม่สำเร็จ: '+e.message}
    finally{bh.loading=false;if(bh.again){bh.again=false;load()}}
  }

  function render(){
    const d=bh.data;if(!d)return;const s=d.summary;
    $('bh-cards').innerHTML=[
      ['ผู้โจมตีในช่วงนี้',num(s.attackers),'IP ที่มี alert, การตัดสินใจ หรือเข้า Honeypot'],
      ['ติดกับดัก',num(s.trapped),'เปิดไฟล์ลวงหรือเข้า shell ลวง'],
      ['เวลาในกับดัก (ค่ากลาง)',dur(s.median_dwell_seconds),'ไม่นับช่วงเงียบเกิน idle timeout'],
      ['ถึงของลวงที่ตามหา',pc(s.loot_rate),'รหัสผ่านหรือข้อมูล / คนที่ติดกับดัก'],
      ['เบาะแสโดย Jev',pc(s.jev_rate),'ผู้โจมตีที่เห็นเบาะแสที่ Jev เลือก']
    ].map(([t,v,h])=>`<div class="card stat"><div class="label">${t}</div><div class="value">${v}</div><div class="hint">${h}</div></div>`).join('');
    const top=Math.max(1,...d.funnel.map(f=>f.count));
    $('bh-funnel').innerHTML=d.funnel.map((f,i)=>{const prev=i?d.funnel[i-1].count:null;
      return `<div class="bh-frow"><span class="bh-flabel">${escapeHtml(f.label)}</span><span class="bh-fbar"><i style="width:${Math.max(2,f.count/top*100)}%"></i></span><b>${num(f.count)}</b><small>${prev?pc(f.count/prev)+' ของขั้นก่อน':''}</small></div>`}).join('');
    const total=Math.max(1,...Object.values(d.stages||{}));
    $('bh-stages').innerHTML=STAGE_ORDER.map(k=>`<div class="bh-frow"><span class="bh-flabel">${chip(k)}</span><span class="bh-fbar"><i class="bh-${k}" style="width:${((d.stages[k]||0)/total*100)}%"></i></span><b>${num(d.stages[k])}</b></div>`).join('');
    $('bh-tools').innerHTML=Object.keys(d.tools||{}).length?Object.entries(d.tools).map(([t,c])=>`<span class="pill info">${escapeHtml(t)} · ${num(c)}</span>`).join(' '):'<span class="data-note">ยังไม่พบ</span>';
    const g=d.jev_vs_fallback,row=(name,x)=>`<tr><td>${name}</td><td>${num(x.attackers)}</td><td>${x.median_depth??'-'}</td><td>${x.median_followed??'-'}</td><td>${dur(x.median_dwell)}</td><td>${pc(x.loot_rate)}</td></tr>`;
    $('bh-jev').innerHTML=row('เห็นเบาะแสที่ Jev เลือก',g.jev)+row('ตัวเลือกสำรองเท่านั้น',g.fallback);
    attackers();timeline();
  }

  function attackers(){
    const d=bh.data;const q=bh.q.toLowerCase();
    const rows=d.attackers.filter(a=>(!q||a.ip.toLowerCase().includes(q)||a.tools.join(' ').includes(q))&&(!bh.onlyTrapped||a.in_decoy));
    $('bh-count').textContent=`${num(rows.length)} / ${num(d.total_attackers)}`;
    $('bh-rows').innerHTML=rows.length?rows.map(a=>`<tr data-bh-ip="${escapeHtml(a.ip)}" class="${a.ip===bh.ip?'selected':''}">
      <td><b>${escapeHtml(a.ip)}</b>${a.jev?' <span class="jev-pick">Jev</span>':''}</td>
      <td class="bh-path">${a.path.map(chip).join('<span class="bh-arrow">›</span>')||'-'}</td>
      <td>${a.tools.map(t=>escapeHtml(t)).join(', ')||'-'}</td>
      <td>${a.max_depth||'-'}</td><td>${num(a.followed)}</td><td>${dur(a.dwell_seconds)}</td>
      <td>${a.reached_data?'<span class="pill bad">ข้อมูล</span>':a.reached_credential?'<span class="pill warn">รหัสผ่าน</span>':'-'}</td>
      <td>${when(a.last)}</td></tr>`).join(''):'<tr><td colspan="8" class="empty">ไม่มีข้อมูลในช่วงเวลานี้</td></tr>';
  }

  function timeline(){
    const box=$('bh-timeline');const d=bh.data;
    if(!bh.ip){box.innerHTML='<p class="data-note">เลือกผู้โจมตีจากตารางเพื่อดูเส้นเวลา ว่าเริ่มจากสำรวจแล้วไปต่อทางไหน และดิ้นรนตรงไหน</p>';return}
    if(bh.dataIp!==bh.ip){box.innerHTML='<p class="data-note">กำลังโหลด…</p>';return}
    const items=d.timeline||[];if(!items.length){box.innerHTML='<p class="data-note">ไม่มีเหตุการณ์ของ IP นี้ในช่วงเวลาที่เลือก</p>';return}
    const start=new Date(items[0].ts).getTime();
    const off=t=>{const s=Math.round((new Date(t).getTime()-start)/1000);return '+'+String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0')};
    const lanes=STAGE_ORDER.map(k=>`<div class="bh-lane"><span class="bh-lane-name">${chip(k)}</span><div class="bh-lane-track">${items.filter(e=>e.stage===k).map(e=>{const pos=items.length>1?(new Date(e.ts).getTime()-start)/Math.max(1,new Date(items[items.length-1].ts).getTime()-start)*100:0;return `<i class="bh-dot bh-${k}${e.followed?' followed':''}" style="left:${pos}%" title="${escapeHtml(off(e.ts)+' '+(SOURCE[e.source]||e.source)+' '+(e.what||'')+' '+(e.target||''))}"></i>`}).join('')}</div></div>`).join('');
    box.innerHTML=`<div class="bh-tl-head"><b>${escapeHtml(bh.ip)}</b><button class="text" id="bh-close" type="button">ปิด</button></div>
      <div class="bh-lanes">${lanes}</div>
      <div class="table-wrap"><table class="bh-steps"><thead><tr><th>เวลา</th><th>ขั้น</th><th>แหล่ง</th><th>เกิดอะไร</th><th>เป้าหมาย</th><th>เบาะแส</th></tr></thead><tbody>
      ${items.slice(-150).map(e=>`<tr><td>${off(e.ts)}</td><td>${chip(e.stage)}</td><td>${escapeHtml(SOURCE[e.source]||e.source)}</td><td>${escapeHtml(e.what||'')}${e.sid?' <small>SID '+escapeHtml(e.sid)+'</small>':''}${e.score!=null?' <small>คะแนน '+escapeHtml(e.score)+'</small>':''}</td><td class="bh-target">${escapeHtml(e.target||'')}</td><td>${e.depth?'ชั้น '+escapeHtml(e.depth):''}${e.followed?' · ตามเบาะแส':''}${(e.clue_by||[]).includes('jev')?' · <b class="jev-pick">Jev</b>':''}</td></tr>`).join('')}
      </tbody></table></div>`;
  }

  function init(){
    if(!$('behavior'))return;
    $('bh-q').addEventListener('input',e=>{bh.q=e.target.value.trim();bh.data&&attackers()});
    $('bh-trapped').addEventListener('change',e=>{bh.onlyTrapped=e.target.checked;bh.data&&attackers()});
    $('behavior').addEventListener('click',e=>{
      const tr=e.target.closest('[data-bh-ip]');if(tr){bh.ip=tr.dataset.bhIp;render();load();return}
      if(e.target.id==='bh-close'){bh.ip=null;render()}
    });
    document.querySelectorAll('.nav-btn[data-view="behavior"]').forEach(b=>b.addEventListener('click',()=>setTimeout(load,0)));
    const w=$('analytics-window');if(w)w.addEventListener('change',load);
    setInterval(()=>{const auto=$('auto-refresh');if(!auto||auto.checked)load()},10000);
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
  window.trapBehavior={load};
})();
