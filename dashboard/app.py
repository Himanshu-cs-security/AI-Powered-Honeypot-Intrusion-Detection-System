"""
dashboard/app.py — HoneyShield v3 — Real-Time Cyber Threat Intelligence

KEY CHANGES vs v2:
  - @st.fragment(run_every="1s") on live sections — no full page reload
  - Pure JS canvas: particle-network + hex grid + radar sweep + scanlines
  - JS live clock updates every second
  - JS animated counters (smooth number rolls)
  - New tabs: Heatmap, Brute Force Tracker, Command Analysis
  - Blocklist manager, session replay, attack velocity
"""

import sys, os
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path: sys.path.insert(0, ROOT)

import streamlit as st
import pandas as pd
import time
from datetime import datetime

from core import logger
from core.config import config
from dashboard.components.charts import (
    classification_donut, attack_timeline, risk_gauge,
    service_radar, risk_histogram, top_attackers_bar,
    classification_timeline, attack_heatmap, velocity_chart, cmd_frequency,
)
from dashboard.components.threat_map import world_threat_map
from adaptive.port_manager import get_status as get_port_status

try:
    from detection.ids import ids as nids
    _HAS_IDS = True
except Exception:
    nids = None; _HAS_IDS = False

try:
    from core.gemini_ai import gemini
    _HAS_GEMINI = True
except Exception:
    gemini = None; _HAS_GEMINI = False

# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(page_title="HoneyShield v3", page_icon="☠",
                   layout="wide", initial_sidebar_state="expanded")
logger.init_db()


# ─────────────────────────────────────────────────────────────────────────────

# GLOBAL CSS + MULTI-LAYER CANVAS BACKGROUND
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;700&family=Orbitron:wght@400;700;900&display=swap');

*,*::before,*::after{box-sizing:border-box}
html,body,[class*="css"],.stApp{
  background:#000!important;
  color:#8899aa!important;
  font-family:'JetBrains Mono',monospace!important;
}
::-webkit-scrollbar{width:3px;height:3px}
::-webkit-scrollbar-thumb{background:#00cfff22;border-radius:2px}

/* ── Gemini AI chat ── */
.gchat{background:#000;border:1px solid #00ff8822;border-radius:6px;padding:10px;margin-top:8px}
.gchat-msg{padding:6px 10px;border-radius:4px;margin:4px 0;font-size:.72rem;line-height:1.6}
.gchat-user{background:#001a00;border-left:2px solid #00ff88;color:#00ff88}
.gchat-ai{background:#000d1a;border-left:2px solid #00cfff;color:#8899aa}
.gchat-meta{font-size:.58rem;color:#1a3040;margin-top:2px}
.gem-status{display:inline-flex;align-items:center;gap:5px;font-size:.65rem}
.gem-dot{width:7px;height:7px;border-radius:50%;animation:lbk 1.5s infinite}

/* ── IDS events ── */
.ids-ev{display:flex;align-items:flex-start;gap:8px;padding:6px 8px;
  border-radius:4px;margin:3px 0;border-left:3px solid transparent;
  background:rgba(255,255,255,.01);font-size:.7rem}
.ids-ev.CRITICAL{border-left-color:#ff3860;background:rgba(255,56,96,.04)}
.ids-ev.HIGH{border-left-color:#ffbe00;background:rgba(255,190,0,.03)}
.ids-ev.MEDIUM{border-left-color:#00cfff;background:rgba(0,207,255,.02)}
.ids-ev.LOW{border-left-color:#00ff88;background:rgba(0,255,136,.01)}
.ids-tag{font-size:.58rem;font-weight:700;padding:2px 7px;border-radius:99px;
  text-transform:uppercase;letter-spacing:1px;white-space:nowrap}
.ids-tag.CRITICAL{background:#100006;color:#ff3860;border:1px solid #ff386044}
.ids-tag.HIGH{background:#100a00;color:#ffbe00;border:1px solid #ffbe0044}
.ids-tag.MEDIUM{background:#001010;color:#00cfff;border:1px solid #00cfff33}
.ids-tag.LOW{background:#001500;color:#00ff88;border:1px solid #00ff8833}
.mitre-badge{font-size:.58rem;color:#1a3040;font-family:'JetBrains Mono',monospace;padding:1px 5px;
  border:1px solid #0a1a1a;border-radius:3px;margin-left:4px}
.ids-desc{flex:1;color:#445566}
.ids-time{font-size:.6rem;color:#1a2a2a;white-space:nowrap}

/* ── Canvas layers ── */
#cv-hex,#cv-particles,#cv-radar,#cv-scan{
  position:fixed;top:0;left:0;width:100%;height:100%;
  pointer-events:none;z-index:0;
}
#cv-hex      {opacity:0.07}
#cv-particles{opacity:0.50}
#cv-radar    {opacity:0.12}
#cv-scan     {opacity:0.04}

/* ── Header ── */
.hs-logo{
  font-family:'Orbitron',sans-serif;font-size:1.9rem;font-weight:900;
  letter-spacing:4px;color:#00cfff;
  text-shadow:0 0 8px #00cfff,0 0 24px #00cfff44,0 0 50px #00cfff22;
  display:inline-block;
}
.hs-sub{
  font-size:.65rem;color:#1a4a5a;letter-spacing:3px;
  text-transform:uppercase;margin-top:2px;
}
#live-clock{
  font-family:'Orbitron',sans-serif;font-size:.9rem;
  color:#00cfff;letter-spacing:2px;
  text-shadow:0 0 8px #00cfff55;
}

/* ── Live badge ── */
.live{display:inline-block;font-size:.58rem;color:#00ff88;
  border:1px solid #00ff8844;border-radius:99px;
  padding:1px 8px;letter-spacing:2px;vertical-align:middle;margin-left:8px;
  animation:lbk 1.4s infinite}
@keyframes lbk{0%,100%{opacity:1}50%{opacity:.15}}

/* ── THREAT-LEVEL banner ── */
.threat-banner{
  display:inline-block;
  font-family:'Orbitron',sans-serif;font-size:.85rem;font-weight:700;
  letter-spacing:3px;padding:3px 12px;border-radius:4px;
}
.t-nominal{color:#00ff88;text-shadow:0 0 10px #00ff88;border:1px solid #00ff8833}
.t-elevated{color:#ffbe00;text-shadow:0 0 10px #ffbe00;animation:tpulse 1.2s infinite alternate;border:1px solid #ffbe0044}
.t-critical{color:#ff3860;text-shadow:0 0 14px #ff3860;animation:tpulse .7s infinite alternate;border:1px solid #ff386055}
@keyframes tpulse{from{opacity:.6}to{opacity:1}}

/* ── KPI cards ── */
.kgrid{display:grid;grid-template-columns:repeat(6,1fr);gap:9px;margin:10px 0}
.kc{background:#000;border:1px solid #0a1218;border-radius:7px;
  padding:13px 8px;text-align:center;position:relative;overflow:hidden;
  transition:border-color .3s,box-shadow .3s}
.kc:hover{border-color:var(--nc);box-shadow:0 0 14px var(--nc-g),inset 0 0 20px rgba(0,0,0,.8)}
.kbar{position:absolute;top:0;left:0;right:0;height:2px;
  background:var(--nc);box-shadow:0 0 8px var(--nc);animation:bg 2s infinite alternate}
@keyframes bg{from{opacity:.6}to{opacity:1;box-shadow:0 0 18px var(--nc)}}
.kico{font-size:1.3rem;margin-bottom:3px}
.kval{font-family:'Orbitron',sans-serif;font-size:1.65rem;font-weight:700;
  color:var(--nc);text-shadow:0 0 10px var(--nc-g);line-height:1;margin-bottom:2px}
.klbl{font-size:.58rem;color:#223344;text-transform:uppercase;letter-spacing:1.5px}

/* ── Section titles ── */
.st2{font-family:'Orbitron',sans-serif;font-size:.6rem;font-weight:700;
  letter-spacing:3px;color:#1a3040;text-transform:uppercase;
  border-bottom:1px solid #08121a;padding-bottom:4px;margin:12px 0 7px}

/* ── Terminal box ── */
.term{background:#000;border:1px solid #0a1a1a;border-radius:5px;
  padding:8px;font-size:.71rem;max-height:340px;overflow-y:auto;position:relative}
.term::before{content:'● ● ●';display:block;color:#1a2a2a;
  letter-spacing:4px;font-size:.58rem;margin-bottom:6px;
  border-bottom:1px solid #0a1414;padding-bottom:5px}
.cr{display:flex;align-items:baseline;padding:2px 4px;border-left:2px solid transparent;margin:1px 0}
.cr:hover{background:rgba(0,207,255,.03)}
.ssh{border-left-color:#00cfff33}.http{border-left-color:#ffbe0033}
.ftp{border-left-color:#00ff8833}.bait{border-left-color:#bf5fff33}
.ts{color:#112022;margin-right:5px;min-width:70px}
.ip{color:#00cfff;margin-right:5px;font-weight:600}
.sv{color:#112a1a;margin-right:5px}
.cm{color:#5a8878} .cm.dng{color:#ff4466}

/* ── Alert feed ── */
.abox{background:#000;border:1px solid #0a1414;border-radius:5px;
  padding:7px;max-height:340px;overflow-y:auto}
.ai{display:flex;align-items:flex-start;gap:7px;padding:6px 7px;
  border-radius:4px;margin:2px 0;border-left:3px solid transparent;
  background:rgba(255,255,255,.01)}
.ai.crit{border-left-color:#ff3860;background:rgba(255,56,96,.04)}
.ai.high{border-left-color:#ffbe00;background:rgba(255,190,0,.03)}
.ai.med {border-left-color:#00cfff;background:rgba(0,207,255,.03)}
.bp{font-size:.59rem;font-weight:700;padding:1px 7px;border-radius:99px;
  text-transform:uppercase;letter-spacing:1px;white-space:nowrap}
.bp.CRITICAL{background:#100006;color:#ff3860;border:1px solid #ff386044}
.bp.HIGH    {background:#100a00;color:#ffbe00;border:1px solid #ffbe0044}
.bp.MEDIUM  {background:#001010;color:#00cfff;border:1px solid #00cfff33}
.am{font-size:.7rem;color:#445566}
.at{font-size:.62rem;color:#1a2a2a;margin-top:1px}

/* ── Brute force tracker ── */
.bft{background:#000;border:1px solid #0a1218;border-radius:6px;padding:10px}
.bft-row{display:flex;align-items:center;gap:10px;padding:5px 6px;border-radius:4px;
  border-left:3px solid #ff386044;margin:3px 0;background:rgba(255,56,96,.02)}
.bft-ip{color:#00cfff;font-size:.75rem;font-weight:600;min-width:100px}
.bft-bar-wrap{flex:1;height:6px;background:#0a0010;border-radius:3px;overflow:hidden}
.bft-bar{height:100%;border-radius:3px;background:linear-gradient(90deg,#ff386055,#ff3860);
  box-shadow:0 0 6px #ff3860;transition:width .5s ease}
.bft-count{color:#ff3860;font-size:.75rem;font-weight:700;min-width:40px;text-align:right}

/* ── Sidebar ── */
[data-testid="stSidebar"]{background:#000!important;border-right:1px solid #08121a!important}
[data-testid="stSidebar"] *{color:#445566!important}

/* ── Tabs ── */
[data-testid="stTabs"] button{
  font-family:'JetBrains Mono',monospace!important;font-size:.68rem!important;
  letter-spacing:1.5px!important;text-transform:uppercase!important;
  color:#223344!important;background:transparent!important;border:none!important;
  border-bottom:2px solid transparent!important;padding-bottom:5px!important;
  transition:all .2s!important}
[data-testid="stTabs"] button[aria-selected="true"]{
  color:#00cfff!important;border-bottom-color:#00cfff!important;
  text-shadow:0 0 8px #00cfff44!important}

/* ── Buttons ── */
.stButton>button{
  background:transparent!important;border:1px solid #00cfff33!important;
  color:#00cfff!important;font-family:'JetBrains Mono',monospace!important;
  font-size:.68rem!important;letter-spacing:1.5px!important;
  text-transform:uppercase!important;padding:6px 14px!important;
  border-radius:4px!important;transition:all .25s!important;position:relative!important;overflow:hidden!important}
.stButton>button:hover{
  border-color:#00cfff!important;color:#fff!important;
  box-shadow:0 0 14px #00cfff33,inset 0 0 18px rgba(0,207,255,.04)!important}
.stButton>button:active{background:rgba(0,207,255,.07)!important}

/* ── Dataframe ── */
[data-testid="stDataFrame"]{border:1px solid #081016!important;border-radius:5px!important}
[data-testid="stDataFrame"] th{background:#000!important;color:#223344!important;
  font-size:.62rem!important;letter-spacing:1.5px!important;text-transform:uppercase!important}
[data-testid="stDataFrame"] td{color:#5a7a8a!important;font-size:.7rem!important}

/* ── Misc ── */
hr{border:none!important;border-top:1px solid #080e14!important;margin:8px 0!important}
.stSelectbox>div{border-color:#081016!important;background:#000!important}
.stSelectbox label,.stSlider label,.stToggle label{color:#223344!important;font-size:.68rem!important}

/* ── Chip ── */
.chip{display:inline-block;background:#001a00;color:#00ff88;
  border:1px solid #00ff8822;border-radius:4px;padding:3px 9px;
  font-size:.68rem;margin:2px;font-family:'JetBrains Mono',monospace}
.chip.hot{background:#1a0000;color:#ff3860;border-color:#ff386033;animation:tpulse .9s infinite alternate}

/* ── Profile ── */
.pcard{background:#000;border:1px solid #081622;border-radius:7px;padding:13px 15px}
.pip{font-family:'Orbitron',sans-serif;font-size:1rem;color:#00cfff;
  text-shadow:0 0 8px #00cfff44;margin-bottom:7px}
.prow{display:flex;gap:18px;flex-wrap:wrap;margin-bottom:5px}
.ps .v{color:#00ff88;font-weight:600} .ps .l{color:#223344;font-size:.62rem;letter-spacing:1px}

/* ── Country bars ── */
.cbar-wrap{height:2px;background:#081016;border-radius:1px;margin-top:2px}
.cbar{height:100%;background:#00cfff;box-shadow:0 0 4px #00cfff;border-radius:1px}
</style>

<!-- ═══════════════ CANVAS BACKGROUND LAYERS ═══════════════ -->
<canvas id="cv-hex"></canvas>
<canvas id="cv-particles"></canvas>
<canvas id="cv-radar"></canvas>
<canvas id="cv-scan"></canvas>

<script>
// ── SHARED RESIZE ──────────────────────────────────────────────
const cvs = ['cv-hex','cv-particles','cv-radar','cv-scan'].map(id=>document.getElementById(id));
function resizeAll(){
  cvs.forEach(c=>{if(c){c.width=window.innerWidth;c.height=window.innerHeight}});
}
resizeAll(); window.addEventListener('resize',resizeAll);

// ── 1. HEX GRID (static but shimmering) ──────────────────────
(function(){
  const c=document.getElementById('cv-hex'); if(!c)return;
  const ctx=c.getContext('2d');
  const R=28;
  function hexPath(cx,cy,r){
    ctx.beginPath();
    for(let i=0;i<6;i++){
      const a=Math.PI/3*i-Math.PI/6;
      i===0?ctx.moveTo(cx+r*Math.cos(a),cy+r*Math.sin(a)):ctx.lineTo(cx+r*Math.cos(a),cy+r*Math.sin(a));
    }
    ctx.closePath();
  }
  let frame=0;
  function draw(){
    ctx.clearRect(0,0,c.width,c.height);
    const cols=Math.ceil(c.width/(R*1.73))+2;
    const rows=Math.ceil(c.height/(R*1.5))+2;
    for(let row=0;row<rows;row++){
      for(let col=0;col<cols;col++){
        const x=col*R*1.73+(row%2)*R*0.865;
        const y=row*R*1.5;
        const pulse=Math.sin(frame*0.04+row*0.3+col*0.2)*0.5+0.5;
        const alpha=0.04+pulse*0.08;
        ctx.strokeStyle=`rgba(0,207,255,${alpha})`;
        ctx.lineWidth=0.5;
        hexPath(x,y,R-1);
        ctx.stroke();
        if(Math.random()<0.0005){
          ctx.fillStyle=`rgba(0,207,255,${alpha*4})`;
          hexPath(x,y,R-1); ctx.fill();
        }
      }
    }
    frame++;
    requestAnimationFrame(draw);
  }
  draw();
})();

// ── 2. PARTICLE NETWORK ────────────────────────────────────────
(function(){
  const c=document.getElementById('cv-particles'); if(!c)return;
  const ctx=c.getContext('2d');
  const N=70, MAX_DIST=130;
  const pts=[];
  function rand(a,b){return a+Math.random()*(b-a)}
  for(let i=0;i<N;i++) pts.push({
    x:rand(0,window.innerWidth),y:rand(0,window.innerHeight),
    vx:rand(-0.25,0.25),vy:rand(-0.25,0.25),
    r:rand(1,2.5),alpha:rand(0.2,0.8)
  });
  function draw(){
    ctx.clearRect(0,0,c.width,c.height);
    pts.forEach(p=>{
      p.x+=p.vx; p.y+=p.vy;
      if(p.x<0)p.x=c.width; if(p.x>c.width)p.x=0;
      if(p.y<0)p.y=c.height; if(p.y>c.height)p.y=0;
    });
    for(let i=0;i<N;i++){
      for(let j=i+1;j<N;j++){
        const dx=pts[i].x-pts[j].x, dy=pts[i].y-pts[j].y;
        const d=Math.sqrt(dx*dx+dy*dy);
        if(d<MAX_DIST){
          const a=(1-d/MAX_DIST)*0.3;
          ctx.beginPath();
          ctx.moveTo(pts[i].x,pts[i].y);
          ctx.lineTo(pts[j].x,pts[j].y);
          ctx.strokeStyle=`rgba(0,207,255,${a})`;
          ctx.lineWidth=0.6; ctx.stroke();
        }
      }
    }
    pts.forEach(p=>{
      ctx.beginPath();
      ctx.arc(p.x,p.y,p.r,0,Math.PI*2);
      ctx.fillStyle=`rgba(0,207,255,${p.alpha})`;
      ctx.shadowBlur=6; ctx.shadowColor='#00cfff';
      ctx.fill(); ctx.shadowBlur=0;
    });
    requestAnimationFrame(draw);
  }
  draw();
})();

// ── 3. RADAR SWEEP ─────────────────────────────────────────────
(function(){
  const c=document.getElementById('cv-radar'); if(!c)return;
  const ctx=c.getContext('2d');
  let angle=0;
  const CX=()=>c.width*0.88, CY=()=>c.height*0.18, RAD=120;
  function draw(){
    ctx.clearRect(0,0,c.width,c.height);
    const cx=CX(),cy=CY();
    // Rings
    [1,.66,.33].forEach(f=>{
      ctx.beginPath(); ctx.arc(cx,cy,RAD*f,0,Math.PI*2);
      ctx.strokeStyle='rgba(0,207,255,0.12)'; ctx.lineWidth=0.8; ctx.stroke();
    });
    // Cross hairs
    ctx.strokeStyle='rgba(0,207,255,0.08)'; ctx.lineWidth=0.5;
    ctx.beginPath();ctx.moveTo(cx-RAD,cy);ctx.lineTo(cx+RAD,cy);ctx.stroke();
    ctx.beginPath();ctx.moveTo(cx,cy-RAD);ctx.lineTo(cx,cy+RAD);ctx.stroke();
    // Sweep gradient
    const g=ctx.createConicalGradient?undefined:null;
    ctx.save(); ctx.translate(cx,cy);
    const sweep=ctx.createLinearGradient(0,0,Math.cos(angle)*RAD,Math.sin(angle)*RAD);
    sweep.addColorStop(0,'rgba(0,207,255,0.35)');
    sweep.addColorStop(1,'rgba(0,207,255,0)');
    ctx.beginPath(); ctx.moveTo(0,0);
    ctx.arc(0,0,RAD,angle-0.6,angle);
    ctx.fillStyle='rgba(0,207,255,0.2)'; ctx.fill();
    // Sweep line
    ctx.beginPath(); ctx.moveTo(0,0);
    ctx.lineTo(Math.cos(angle)*RAD,Math.sin(angle)*RAD);
    ctx.strokeStyle='rgba(0,255,160,0.6)'; ctx.lineWidth=1.5; ctx.stroke();
    ctx.restore();
    angle+=0.025; requestAnimationFrame(draw);
  }
  draw();
})();

// ── 4. SCANLINE OVERLAY ────────────────────────────────────────
(function(){
  const c=document.getElementById('cv-scan'); if(!c)return;
  const ctx=c.getContext('2d');
  let y=0;
  function draw(){
    ctx.clearRect(0,0,c.width,c.height);
    // Rolling scanline
    ctx.fillStyle='rgba(0,207,255,0.12)';
    ctx.fillRect(0,y,c.width,2);
    // Static scanlines
    for(let i=0;i<c.height;i+=4){
      ctx.fillStyle='rgba(0,0,0,0.06)'; ctx.fillRect(0,i,c.width,1);
    }
    y=(y+1.2)%c.height; requestAnimationFrame(draw);
  }
  draw();
})();

// ── 5. LIVE CLOCK ─────────────────────────────────────────────
function updateClock(){
  const el=document.getElementById('live-clock');
  if(el) el.textContent=new Date().toISOString().replace('T',' ').slice(0,19)+' UTC';
  setTimeout(updateClock,1000);
}
updateClock();
</script>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# SIDEBAR
# ─────────────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("""
    <div style='text-align:center;padding:10px 0 6px'>
      <div style='font-family:Orbitron,sans-serif;font-size:.95rem;color:#00cfff;
           text-shadow:0 0 8px #00cfff;letter-spacing:3px'>HONEY<span style='color:#ff3860'>SHIELD</span></div>
      <div style='font-size:.55rem;color:#1a3a4a;letter-spacing:2px;margin-top:2px'>AI DECEPTION PLATFORM v3</div>
    </div>""", unsafe_allow_html=True)
    st.markdown("<hr/>", unsafe_allow_html=True)

    st.markdown("<div style='font-size:.6rem;color:#1a3040;letter-spacing:2px;margin-bottom:5px'>SERVICES</div>",
                unsafe_allow_html=True)
    for lbl,port,col in [("SSH Honeypot",":2222","#00cfff"),
                          ("HTTP Honeypot",":8080","#ffbe00"),
                          ("FTP Honeypot",":2121","#00ff88")]:
        st.markdown(f"""
        <div style='display:flex;align-items:center;padding:3px 0;gap:6px'>
          <span style='width:6px;height:6px;background:#00ff88;border-radius:50%;
            box-shadow:0 0 6px #00ff88;display:inline-block;animation:lbk 1.5s infinite'></span>
          <span style='font-size:.7rem;color:#334455'>{lbl}</span>
          <span style='margin-left:auto;font-size:.68rem;color:{col}'>{port}</span>
        </div>""", unsafe_allow_html=True)

    st.markdown("<hr/>", unsafe_allow_html=True)

    # Bait ports
    bait_ports = get_port_status()
    st.markdown("<div style='font-size:.6rem;color:#1a3040;letter-spacing:2px;margin-bottom:5px'>BAIT PORTS</div>",
                unsafe_allow_html=True)
    if bait_ports:
        for bp in bait_ports:
            cls = "hot" if bp["hits"] > 0 else ""
            st.markdown(f'<div class="chip {cls}">:{bp["port"]} ▸ {bp["hits"]}hits · {bp["expires_in"]}s</div>',
                        unsafe_allow_html=True)
    else:
        st.markdown("<div style='font-size:.68rem;color:#1a2a2a'>No bait ports active</div>",
                    unsafe_allow_html=True)

    st.markdown("<hr/>", unsafe_allow_html=True)

    # Blocklist manager
    st.markdown("<div style='font-size:.6rem;color:#1a3040;letter-spacing:2px;margin-bottom:5px'>BLOCKLIST</div>",
                unsafe_allow_html=True)
    bl_ip = st.text_input("Block IP:", placeholder="e.g. 1.2.3.4", label_visibility="collapsed")
    if st.button("⛔ Add to Blocklist") and bl_ip.strip():
        bl_path = os.path.join(ROOT, "data", "blocklist.txt")
        os.makedirs(os.path.dirname(bl_path), exist_ok=True)
        with open(bl_path, "a") as f:
            f.write(bl_ip.strip() + "\n")
        st.success(f"Blocked: {bl_ip}")
    # Show blocklist
    bl_path = os.path.join(ROOT, "data", "blocklist.txt")
    if os.path.exists(bl_path):
        with open(bl_path) as f:
            blocked = [l.strip() for l in f if l.strip()]
        if blocked:
            for bip in blocked[-5:]:
                st.markdown(f'<div class="chip hot">⛔ {bip}</div>', unsafe_allow_html=True)

    st.markdown("<hr/>", unsafe_allow_html=True)

    if st.button("⬇ Export CSV"):
        csv_data = logger.export_sessions_csv()
        st.download_button("💾 Download", csv_data, "honeyshield_sessions.csv", "text/csv",
                           key="dl_csv")
    if st.button("🗑 Purge Old Data"):
        logger.purge_old_data(7)
        st.success("Old records purged")
    if st.button("🔄 Retrain AI"):
        with st.spinner("Training..."):
            from ai.train import train_model
            train_model()
            st.success("Model retrained!")

    st.markdown("<div style='font-size:.58rem;color:#0a1a22;text-align:center;margin-top:8px'>AH-AIDD © 2025</div>",
                unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# STATIC HEADER (renders once)
# ─────────────────────────────────────────────────────────────────────────────
hcol, tcol = st.columns([3, 1])
with hcol:
    st.markdown("""
    <div style='display:flex;align-items:center;gap:10px;margin-bottom:2px'>
      <span class='hs-logo'>☠ HONEYSHIELD</span>
      <span class='live'>LIVE</span>
    </div>
    <div class='hs-sub'>Adaptive Honeypot · AI-Driven Deception · Real-Time Threat Intelligence</div>
    """, unsafe_allow_html=True)
with tcol:
    st.markdown("""
    <div style='text-align:right;padding-top:4px'>
      <div style='font-size:.58rem;color:#1a3040;letter-spacing:2px'>SYSTEM TIME</div>
      <div id='live-clock' style='font-family:Orbitron,sans-serif;font-size:.85rem;
           color:#00cfff;letter-spacing:2px'></div>
      <div style='font-size:.58rem;color:#112022;margin-top:2px'>Node: HONEYPOT-01 · Active</div>
    </div>""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# REAL-TIME KPI BAR — updates every 1 second
# ─────────────────────────────────────────────────────────────────────────────
@st.fragment(run_every="1s")
def kpi_bar():
    s = logger.get_stats()
    avg_r = s.get("avg_risk", 0)
    max_r = s.get("max_risk", 0)
    crit  = s.get("critical_alerts", 0)

    threat_cls = "t-critical" if avg_r >= 70 else "t-elevated" if avg_r >= 40 else "t-nominal"
    threat_lbl = "CRITICAL"   if avg_r >= 70 else "ELEVATED"   if avg_r >= 40 else "NOMINAL"

    kpis = [
        ("#00cfff","#00cfff22","📡", s["total_sessions"],   "SESSIONS"),
        ("#ff3860","#ff386022","🌐", s["unique_ips"],       "UNIQUE IPs"),
        ("#00ff88","#00ff8822","💬", s["total_commands"],   "COMMANDS"),
        ("#ffbe00","#ffbe0022","⚡", s.get("active_sessions",0), "ACTIVE"),
        ("#bf5fff","#bf5fff22","☠",  crit,                  "CRITICAL"),
        ("#ff3860","#ff386022","📊", f"{max_r:.0f}",        "MAX RISK"),
    ]
    html = '<div class="kgrid">'
    for nc, ng, ico, val, lbl in kpis:
        html += f'<div class="kc" style="--nc:{nc};--nc-g:{ng}"><div class="kbar"></div><div class="kico">{ico}</div><div class="kval">{val}</div><div class="klbl">{lbl}</div></div>'
    html += '</div>'
    html += f'<div style="text-align:right;margin-top:2px"><span class="threat-banner {threat_cls}">{threat_lbl}</span><span style="font-size:.62rem;color:#1a3040;margin-left:8px">AVG RISK: {avg_r}</span></div>'
    st.markdown(html, unsafe_allow_html=True)

kpi_bar()
st.markdown("<hr/>", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# TABS
# ─────────────────────────────────────────────────────────────────────────────
tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8, tab9 = st.tabs([
    "📊 OVERVIEW", "🌍 THREAT MAP", "💻 LIVE FEED",
    "🔥 HEATMAP",  "🔨 BRUTE FORCE", "🛡 IDS", "🔍 IP PROFILER",
    "🤖 GEMINI AI", "⚙ SETTINGS"
])

# ════════ TAB 1: OVERVIEW ════════════════════════════════════════════════════
with tab1:
    # Row 1 — Charts refresh every 3s
    @st.fragment(run_every="3s")
    def overview_charts():
        sessions = logger.fetch_sessions(500)
        s = logger.get_stats()
        r1, r2, r3 = st.columns([1,2,1])
        with r1:
            st.markdown('<div class="st2">Threat Classification</div>', unsafe_allow_html=True)
            st.plotly_chart(classification_donut(s.get("by_class",[])),
                            use_container_width=True, config={"displayModeBar":False})
        with r2:
            st.markdown('<div class="st2">Attack Timeline (15-min)</div>', unsafe_allow_html=True)
            st.plotly_chart(attack_timeline(sessions),
                            use_container_width=True, config={"displayModeBar":False})
        with r3:
            st.markdown('<div class="st2">Threat Gauge</div>', unsafe_allow_html=True)
            st.plotly_chart(risk_gauge(s.get("avg_risk",0)),
                            use_container_width=True, config={"displayModeBar":False})

        r4, r5, r6, r7 = st.columns(4)
        with r4:
            st.markdown('<div class="st2">Vector Radar</div>', unsafe_allow_html=True)
            st.plotly_chart(service_radar(sessions), use_container_width=True, config={"displayModeBar":False})
        with r5:
            st.markdown('<div class="st2">Risk Distribution</div>', unsafe_allow_html=True)
            st.plotly_chart(risk_histogram(sessions), use_container_width=True, config={"displayModeBar":False})
        with r6:
            st.markdown('<div class="st2">Top Attackers</div>', unsafe_allow_html=True)
            st.plotly_chart(top_attackers_bar(sessions), use_container_width=True, config={"displayModeBar":False})
        with r7:
            st.markdown('<div class="st2">Class Breakdown</div>', unsafe_allow_html=True)
            st.plotly_chart(classification_timeline(sessions), use_container_width=True, config={"displayModeBar":False})

    overview_charts()

    # Session table — updates every 5s
    @st.fragment(run_every="5s")
    def session_table():
        sessions = logger.fetch_sessions(200)
        st.markdown('<div class="st2">Session Log</div>', unsafe_allow_html=True)
        if sessions:
            df = pd.DataFrame(sessions, columns=[
                "IP","Port","Service","Started","Ended","Dur(s)",
                "Logins","Cmds","Class","Risk","Country","City","Lat","Lon"
            ]).drop(columns=["Lat","Lon"])
            df["Dur(s)"] = df["Dur(s)"].apply(lambda x: f"{x:.1f}" if x else "—")
            df["Risk"] = df["Risk"].apply(lambda x: f"{x:.0f}")
            df["Started"] = df["Started"].apply(lambda x: x[5:19] if x else "")
            st.dataframe(df, use_container_width=True, height=270, hide_index=True)
        else:
            st.info("No sessions yet. Run tests/simulate_attack.py")

    session_table()

# ════════ TAB 2: THREAT MAP ══════════════════════════════════════════════════
with tab2:
    @st.fragment(run_every="5s")
    def threat_map_tab():
        sessions = logger.fetch_sessions(500)
        mc, gc = st.columns([3,1])
        with mc:
            st.markdown('<div class="st2">Global Threat Map — Live Attacker Origins</div>', unsafe_allow_html=True)
            st.plotly_chart(world_threat_map(sessions), use_container_width=True, config={"displayModeBar":False})
        with gc:
            st.markdown('<div class="st2">Top Countries</div>', unsafe_allow_html=True)
            if sessions:
                df = pd.DataFrame(sessions, columns=["ip","port","service","started_at","ended_at","duration",
                    "login_attempts","cmd_count","classification","risk_score","country","city","lat","lon"])
                cc = df["country"].value_counts().head(10).reset_index()
                cc.columns = ["country","attacks"]
                total = max(len(df), 1)
                for _, row in cc.iterrows():
                    pct = int(row["attacks"]/total*100)
                    st.markdown(f"""
                    <div style='margin:4px 0;font-size:.7rem'>
                      <div style='display:flex;justify-content:space-between;margin-bottom:2px'>
                        <span style='color:#445566'>{row['country'] or 'Unknown'}</span>
                        <span style='color:#00cfff'>{row['attacks']}</span>
                      </div>
                      <div class='cbar-wrap'><div class='cbar' style='width:{pct}%'></div></div>
                    </div>""", unsafe_allow_html=True)
            else:
                st.caption("No geo data yet.")

    threat_map_tab()

# ════════ TAB 3: LIVE COMMAND FEED ═══════════════════════════════════════════
with tab3:
    @st.fragment(run_every="1s")
    def live_feed():
        commands = logger.fetch_recent_commands(200)
        alerts   = logger.fetch_alerts(100)
        cc, ac = st.columns([3,1])
        DANG = {"wget","curl","chmod","rm","bash","python","perl","nc","ncat","mkfifo","exec"}

        with cc:
            st.markdown('<div class="st2">Live Attack Terminal <span class="live">LIVE</span></div>',
                        unsafe_allow_html=True)
            if commands:
                lines = []
                for ts, ip, svc, cmd in commands[:80]:
                    t = ts[11:19] if len(ts)>19 else ts
                    cls = svc.lower()
                    is_d = any(d in cmd.lower() for d in DANG)
                    cm_cls = "cm dng" if is_d else "cm"
                    lines.append(f'<div class="cr {cls}"><span class="ts">{t}</span>'
                                 f'<span class="ip">{ip}</span><span class="sv">[{svc}]</span>'
                                 f'<span class="{cm_cls}">{cmd[:100]}</span></div>')
                st.markdown('<div class="term">'+"".join(lines)+'</div>', unsafe_allow_html=True)
            else:
                st.info("No commands yet.")

            # Velocity chart
            st.markdown('<div class="st2" style="margin-top:10px">Command Velocity</div>', unsafe_allow_html=True)
            st.plotly_chart(velocity_chart(commands), use_container_width=True, config={"displayModeBar":False})

        with ac:
            st.markdown('<div class="st2">Alert Stream</div>', unsafe_allow_html=True)
            if alerts:
                html = '<div class="abox">'
                for ts, ip, level, msg in alerts:
                    lu = level.upper()
                    cls = "crit" if lu=="CRITICAL" else "high" if lu=="HIGH" else "med"
                    t = ts[11:19] if len(ts)>19 else ts
                    html += (f'<div class="ai {cls}"><div><span class="bp {lu}">{lu}</span></div>'
                             f'<div style="flex:1"><div class="am">{ip}: {msg[:55]}</div>'
                             f'<div class="at">{t} UTC</div></div></div>')
                html += '</div>'
                st.markdown(html, unsafe_allow_html=True)
            else:
                st.caption("No alerts.")

            if commands:
                df_c = pd.DataFrame(commands, columns=["ts","ip","svc","cmd"])
                dn = df_c["cmd"].apply(lambda c: any(d in c.lower() for d in DANG)).sum()
                st.markdown(f"""
                <div style='margin-top:10px;font-size:.7rem'>
                  <div style='color:#223344;margin-bottom:6px'>COMMAND STATS</div>
                  Total: <span style='color:#00cfff'>{len(df_c)}</span><br>
                  Dangerous: <span style='color:#ff3860'>{dn}</span><br>
                  Safe: <span style='color:#00ff88'>{len(df_c)-dn}</span>
                </div>""", unsafe_allow_html=True)

    live_feed()

# ════════ TAB 4: ATTACK HEATMAP ══════════════════════════════════════════════
with tab4:
    @st.fragment(run_every="10s")
    def heatmap_tab():
        sessions = logger.fetch_sessions(500)
        commands = logger.fetch_recent_commands(2000)
        h1, h2 = st.columns([2,1])
        with h1:
            st.markdown('<div class="st2">24h × Weekday Attack Heatmap</div>', unsafe_allow_html=True)
            st.plotly_chart(attack_heatmap(sessions), use_container_width=True, config={"displayModeBar":False})
        with h2:
            st.markdown('<div class="st2">Command Frequency Analysis</div>', unsafe_allow_html=True)
            st.plotly_chart(cmd_frequency(commands), use_container_width=True, config={"displayModeBar":False})

    heatmap_tab()

# ════════ TAB 5: BRUTE FORCE TRACKER ═════════════════════════════════════════
with tab5:
    @st.fragment(run_every="2s")
    def brute_force_tab():
        sessions = logger.fetch_sessions(500)
        st.markdown('<div class="st2">Brute Force / Login Attempt Tracker <span class="live">LIVE</span></div>',
                    unsafe_allow_html=True)
        if not sessions:
            st.info("No data yet."); return

        df = pd.DataFrame(sessions, columns=["ip","port","service","started_at","ended_at","duration",
            "login_attempts","cmd_count","classification","risk_score","country","city","lat","lon"])

        # Top brute-force IPs
        bf = df.groupby("ip").agg(
            total_logins=("login_attempts","sum"),
            sessions=("service","count"),
            max_risk=("risk_score","max"),
            country=("country","first"),
        ).sort_values("total_logins",ascending=False).head(15).reset_index()

        max_l = max(bf["total_logins"].max(), 1)
        html = '<div class="bft">'
        for _, row in bf.iterrows():
            pct = int(row["total_logins"]/max_l*100)
            rc = "#ff3860" if row["max_risk"]>=70 else "#ffbe00" if row["max_risk"]>=40 else "#00ff88"
            html += f"""
            <div class="bft-row">
              <div class="bft-ip">{row['ip']}</div>
              <div style='font-size:.62rem;color:#334455;min-width:60px'>{row['country'] or 'Unknown'}</div>
              <div class="bft-bar-wrap"><div class="bft-bar" style="width:{pct}%;background:linear-gradient(90deg,{rc}44,{rc});box-shadow:0 0 6px {rc}"></div></div>
              <div class="bft-count" style="color:{rc}">{int(row['total_logins'])}</div>
              <div style='font-size:.62rem;color:#334455;min-width:50px'>sessions:{int(row['sessions'])}</div>
            </div>"""
        html += '</div>'
        st.markdown(html, unsafe_allow_html=True)

        st.markdown('<div class="st2" style="margin-top:14px">Login Attempt Statistics</div>',
                    unsafe_allow_html=True)
        bc1, bc2, bc3, bc4 = st.columns(4)
        with bc1:
            st.metric("Total Login Attempts", int(df["login_attempts"].sum()))
        with bc2:
            st.metric("Avg per Session", f"{df['login_attempts'].mean():.1f}")
        with bc3:
            heavy = len(df[df["login_attempts"]>=5])
            st.metric("Heavy Brute (≥5)", heavy)
        with bc4:
            st.metric("Max Single Session", int(df["login_attempts"].max()))

        # Service breakdown pie for brute-force
        st.markdown('<div class="st2" style="margin-top:10px">Brute Force by Service</div>',
                    unsafe_allow_html=True)
        svc_bf = df[df["login_attempts"]>0].groupby("service")["login_attempts"].sum().reset_index()
        if not svc_bf.empty:
            import plotly.graph_objects as go
            colors = {"SSH":"#00cfff","HTTP":"#ffbe00","FTP":"#00ff88","BAIT":"#bf5fff"}
            fig = go.Figure(go.Pie(labels=svc_bf["service"],values=svc_bf["login_attempts"],
                marker=dict(colors=[colors.get(s,"#556677") for s in svc_bf["service"]],
                            line=dict(color="#000",width=2)),hole=0.55,
                textinfo="label+percent",textfont=dict(size=11,color="#fff")))
            fig.update_layout(paper_bgcolor="#000",plot_bgcolor="#000",
                font=dict(color="#8899aa"),margin=dict(l=10,r=10,t=30,b=10),
                showlegend=False,height=220)
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar":False})

    brute_force_tab()

with tab6:
    st.markdown('<div class="st2">Network Intrusion Detection System <span class="live">LIVE</span></div>', unsafe_allow_html=True)
    @st.fragment(run_every="2s")
    def ids_tab():
        if not _HAS_IDS:
            st.warning("IDS module not available."); return
        stats = nids.get_stats()
        events = nids.get_events(limit=200, severity_min="LOW")

        # IDS KPIs
        ic1,ic2,ic3,ic4,ic5 = st.columns(5)
        with ic1: st.metric("Total Events",    stats["total_events"])
        with ic2: st.metric("CRITICAL",         stats["events_by_severity"].get("CRITICAL",0))
        with ic3: st.metric("HIGH",             stats["events_by_severity"].get("HIGH",0))
        with ic4: st.metric("Attacker IPs",     stats["unique_ips"])
        with ic5: st.metric("Top Attacker",     stats.get("top_attacker","N/A"))

        ec, sc = st.columns([3,1])
        with ec:
            st.markdown('<div class="st2">Intrusion Event Stream</div>', unsafe_allow_html=True)
            if events:
                html = '<div class="abox">'
                for ev in events[:80]:
                    sev = ev['severity']
                    t   = ev['timestamp'][11:19] if len(ev['timestamp'])>19 else ev['timestamp']
                    mit = f'<span class="mitre-badge">{ev["mitre_id"]}</span>' if ev.get('mitre_id') else ''
                    html += (f'<div class="ids-ev {sev}">'
                             f'<span class="ids-tag {sev}">{sev}</span>'
                             f'<div class="ids-desc">'
                             f'<b style="color:#8899aa">{ev["attack_type"]}</b>{mit}<br>'
                             f'{ev["description"][:120]}'
                             f'<div style="font-size:.62rem;color:#1a3040;margin-top:2px">IP: {ev["ip"]} · {ev.get("mitre_name","")}  </div>'
                             f'</div><span class="ids-time">{t}</span></div>')
                html += '</div>'
                st.markdown(html, unsafe_allow_html=True)
            else:
                st.info("No intrusion events yet. Run tests/simulate_attack.py")

        with sc:
            st.markdown('<div class="st2">Attack Types</div>', unsafe_allow_html=True)
            by_type = stats.get("events_by_type",{})
            if by_type:
                import plotly.graph_objects as go
                TYPE_COLORS = {"PORT_SCAN":"#00cfff","DDOS_FLOOD":"#ff3860",
                    "BRUTE_FORCE":"#ffbe00","EXPLOITATION":"#ff3860",
                    "RECON":"#bf5fff","HTTP_SCAN":"#00cfff",
                    "CREDENTIAL_STUFFING":"#ffbe00","DATA_EXFILTRATION":"#ff3860",
                    "LATERAL_MOVEMENT":"#bf5fff","DISTRIBUTED_DDOS":"#ff3860"}
                labels=list(by_type.keys()); vals=list(by_type.values())
                colors=[TYPE_COLORS.get(l,"#556677") for l in labels]
                fig=go.Figure(go.Pie(labels=labels,values=vals,
                    marker=dict(colors=colors,line=dict(color="#000",width=2)),
                    hole=0.55,textinfo="percent",textfont=dict(size=10,color="#fff")))
                fig.update_layout(paper_bgcolor="#000",font=dict(color="#8899aa"),
                    margin=dict(l=5,r=5,t=30,b=5),showlegend=False,height=220)
                st.plotly_chart(fig, use_container_width=True, config={"displayModeBar":False})
            st.markdown('<div class="st2" style="margin-top:10px">MITRE ATT&CK</div>', unsafe_allow_html=True)
            mitre = {}
            for ev in events:
                if ev.get('mitre_id'):
                    key = f"{ev['mitre_id']} {ev['mitre_name']}"
                    mitre[key] = mitre.get(key,0)+1
            for k,v in sorted(mitre.items(),key=lambda x:-x[1])[:8]:
                st.markdown(f'<div style="font-size:.68rem;color:#334455;margin:2px 0">'
                            f'<span class="mitre-badge">{k[:30]}</span> '
                            f'<span style="color:#00cfff">{v}x</span></div>', unsafe_allow_html=True)
    ids_tab()

# ════════ TAB 7: IP PROFILER ════════════════════════════════════════════════
with tab7:
    sessions_all = logger.fetch_sessions(500)
    all_ips = sorted(set(s[0] for s in sessions_all)) if sessions_all else []
    if not all_ips:
        st.info("No sessions yet.")
    else:
        sel_ip = st.selectbox("Select IP:", all_ips, format_func=lambda x: f"⚡ {x}")
        if sel_ip:
            @st.fragment(run_every="3s")
            def ip_profile(ip=sel_ip):
                p = logger.fetch_ip_profile(ip)
                if not p:
                    st.warning(f"No profile for {ip}"); return
                risk  = p.get("avg_risk",0)
                max_r = p.get("max_risk",0)
                rc = "#ff3860" if risk>=70 else "#ffbe00" if risk>=40 else "#00ff88"
                st.markdown(f"""
                <div class="pcard">
                  <div class="pip">⚡ {p['ip']}</div>
                  <div class="prow">
                    <div class="ps"><span class="v">{p['sessions']}</span><span class="l"> SESSIONS</span></div>
                    <div class="ps"><span class="v">{p['total_cmds']}</span><span class="l"> COMMANDS</span></div>
                    <div class="ps"><span class="v" style="color:{rc}">{p['avg_risk']}</span><span class="l"> AVG RISK</span></div>
                    <div class="ps"><span class="v" style="color:{rc}">{max_r:.0f}</span><span class="l"> MAX RISK</span></div>
                    <div class="ps"><span class="v">{p.get('country','?')}</span><span class="l"> COUNTRY</span></div>
                    <div class="ps"><span class="v">{p.get('city','?')}</span><span class="l"> CITY</span></div>
                  </div>
                  <div style='font-size:.68rem;color:#1a3040;margin-top:3px'>
                    Services: <span style='color:#334455'>{p.get('services','')}</span> &nbsp;|&nbsp;
                    Classes: <span style='color:#334455'>{p.get('classes','')}</span>
                  </div>
                  <div style='font-size:.65rem;color:#112022;margin-top:3px'>
                    First seen: {p.get('first_seen','')[:19]} &nbsp;|&nbsp; Last seen: {p.get('last_seen','')[:19]}
                  </div>
                </div>""", unsafe_allow_html=True)

                recent = p.get("recent_commands",[])
                if recent:
                    st.markdown('<div class="st2" style="margin-top:10px">Recent Commands</div>',
                                unsafe_allow_html=True)
                    DANG={"wget","curl","chmod","rm","bash","python","nc"}
                    lines=[]
                    for cmd,ts in recent:
                        t=ts[11:19] if len(ts)>19 else ts
                        is_d=any(d in cmd.lower() for d in DANG)
                        lines.append(f'<div class="cr"><span class="ts">{t}</span>'
                                     f'<span class="{"cm dng" if is_d else "cm"}">{cmd[:100]}</span></div>')
                    st.markdown('<div class="term">'+"".join(lines)+'</div>', unsafe_allow_html=True)
            ip_profile()

# ════════ TAB 8: GEMINI AI ANALYST ══════════════════════════════════════════
with tab8:
    st.markdown('<div class="st2">🤖 Gemini AI Threat Analyst</div>', unsafe_allow_html=True)
    # Status indicator
    gem_ok = _HAS_GEMINI and gemini and gemini.is_ready
    dot_col = "#00ff88" if gem_ok else "#ff3860"
    status_lbl = f'Online — {gemini.MODEL_NAME if gem_ok else ""}<br><span style="color:#1a3040;font-size:.62rem">{"" if gem_ok else (gemini.error_msg if gemini else "Module not loaded")}</span>' if _HAS_GEMINI and gemini else "Not available"
    st.markdown(f'<div class="gem-status"><div class="gem-dot" style="background:{dot_col};box-shadow:0 0 6px {dot_col}"></div><span style="color:{dot_col}">{"ONLINE" if gem_ok else "OFFLINE"}</span><span style="color:#1a3040;font-size:.62rem;margin-left:6px">{(gemini.MODEL_NAME) if gem_ok else ""}</span></div>', unsafe_allow_html=True)

    if not gem_ok:
        st.warning('⚠️ Set your **GEMINI_API_KEY** environment variable to enable AI analysis.')
        st.code("set GEMINI_API_KEY=your_api_key_here  # Windows\n" \
                "export GEMINI_API_KEY=your_api_key_here  # Linux/Mac", language="bash")
        st.info("Get a free API key at: https://aistudio.google.com/app/apikey")
    else:
        ga1, ga2 = st.columns([2,1])
        with ga1:
            st.markdown('<div class="st2">Live Threat Chat</div>', unsafe_allow_html=True)
            # Chat session state
            if "gem_history" not in st.session_state:
                st.session_state.gem_history = []
            if "gem_reset" not in st.session_state:
                st.session_state.gem_reset = False
            if st.session_state.gem_reset:
                st.session_state.gem_history = []
                gemini.reset_chat()
                st.session_state.gem_reset = False
            # Display history
            if st.session_state.gem_history:
                msgs_html = '<div class="gchat">'
                for role, msg, ts in st.session_state.gem_history[-12:]:
                    cls = "gchat-user" if role=="user" else "gchat-ai"
                    icon = "👤" if role=="user" else "🤖"
                    msgs_html += (f'<div class="gchat-msg {cls}">{icon} {msg[:600]}'
                                  f'<div class="gchat-meta">{ts}</div></div>')
                msgs_html += '</div>'
                st.markdown(msgs_html, unsafe_allow_html=True)
            else:
                st.markdown('<div class="gchat"><div class="gchat-msg gchat-ai">🤖 HoneyShield AI ready. Ask me about your current threat landscape, specific attack types, or request countermeasure recommendations.</div></div>', unsafe_allow_html=True)
            # Input
            user_q = st.text_input("", placeholder="Ask about threats... e.g. 'What attack type is most critical right now?'",
                                   key="gem_input", label_visibility="collapsed")
            bc1, bc2, bc3 = st.columns([1,1,2])
            with bc1:
                send = st.button("➤ Send", key="gem_send")
            with bc2:
                if st.button("🔄 Reset", key="gem_reset_btn"):
                    st.session_state.gem_reset = True
                    st.rerun()
            if send and user_q.strip():
                ctx = logger.get_stats()
                if _HAS_IDS and nids:
                    ids_st = nids.get_stats()
                    ctx.update({"events_by_type": ids_st.get("events_by_type",{})})
                with st.spinner("🤖 Analyzing..."):
                    answer = gemini.chat(user_q, context=ctx)
                ts_now = datetime.utcnow().strftime("%H:%M UTC")
                st.session_state.gem_history.append(("user", user_q, ts_now))
                st.session_state.gem_history.append(("ai", answer, ts_now))
                st.rerun()

        with ga2:
            st.markdown('<div class="st2">Quick Analysis</div>', unsafe_allow_html=True)
            if st.button("📄 Threat Report", key="g_report"):
                sessions = logger.fetch_sessions(500)
                all_ips2 = list(set(s[0] for s in sessions)) if sessions else []
                if all_ips2:
                    p = logger.fetch_ip_profile(all_ips2[0])
                    evs = nids.get_events(50) if _HAS_IDS and nids else []
                    with st.spinner("🤖 Generating threat report..."):
                        report = gemini.analyze_threat(all_ips2[0], p, evs)
                    st.markdown(f'<div class="gchat"><div class="gchat-msg gchat-ai">🤖 {report}</div></div>',
                                unsafe_allow_html=True)
            if st.button("🛡 Countermeasures", key="g_counter"):
                evs = nids.get_events(100) if _HAS_IDS and nids else []
                types = list(set(e["attack_type"] for e in evs))
                sessions2 = logger.fetch_sessions(100)
                ips2 = list(set(s[0] for s in sessions2))[:5]
                with st.spinner("🤖 Generating countermeasures..."):
                    cm = gemini.suggest_countermeasures(types or ["Brute Force","Port Scan"], ips2)
                st.markdown(f'<div class="gchat"><div class="gchat-msg gchat-ai">🤖 {cm}</div></div>',
                            unsafe_allow_html=True)
            if st.button("📊 Executive Brief", key="g_brief"):
                evs = nids.get_events(200) if _HAS_IDS and nids else []
                with st.spinner("🤖 Writing executive brief..."):
                    brief = gemini.summarize_ids_events(evs) if evs else gemini.chat("No IDS events yet. Describe what HoneyShield monitors.")
                st.markdown(f'<div class="gchat"><div class="gchat-msg gchat-ai">🤖 {brief}</div></div>',
                            unsafe_allow_html=True)
            st.markdown('<div class="st2" style="margin-top:12px">Explain Attack Type</div>', unsafe_allow_html=True)
            atk_types = ["PORT_SCAN","DDOS_FLOOD","BRUTE_FORCE","EXPLOITATION","RECON",
                         "CREDENTIAL_STUFFING","DATA_EXFILTRATION","LATERAL_MOVEMENT"]
            sel_atk = st.selectbox("", atk_types, label_visibility="collapsed")
            if st.button("💡 Explain", key="g_explain"):
                with st.spinner():
                    expl = gemini.explain_attack_type(sel_atk)
                st.markdown(f'<div class="gchat"><div class="gchat-msg gchat-ai">🤖 {expl}</div></div>',
                            unsafe_allow_html=True)

# ════════ TAB 9: SETTINGS ════════════════════════════════════════════════════════════
with tab9:
    st.markdown('<div class="st2">System Configuration</div>', unsafe_allow_html=True)
    ca, cb = st.columns(2)
    with ca:
        st.markdown("""
        <div style='font-size:.7rem;color:#334455;line-height:2.2'>
          SSH Port: <span style='color:#00cfff'>2222</span><br>
          HTTP Port: <span style='color:#ffbe00'>8080</span><br>
          FTP Port:  <span style='color:#00ff88'>2121</span><br>
          Bait Range: <span style='color:#bf5fff'>9000-9999</span><br>
          Bait TTL: <span style='color:#00cfff'>300s</span><br>
          DB: <span style='color:#334455'>data/honeypot.db</span>
        </div>""", unsafe_allow_html=True)
    with cb:
        st.markdown("""
        <div style='font-size:.7rem;color:#334455;line-height:2.2'>
          AI Model: <span style='color:#00ff88'>Random Forest (150 trees)</span><br>
          Features: <span style='color:#00cfff'>7 behavioral</span><br>
          Classes: <span style='color:#00cfff'>4 attack types</span><br>
          Geo API: <span style='color:#334455'>ip-api.com</span><br>
          Tarpitting: <span style='color:#00ff88'>ENABLED</span><br>
          Shell Commands: <span style='color:#00cfff'>30+</span>
        </div>""", unsafe_allow_html=True)

    st.markdown("<hr/>", unsafe_allow_html=True)
    st.markdown('<div class="st2">Quick Actions</div>', unsafe_allow_html=True)
    qa1, qa2, qa3 = st.columns(3)
    with qa1:
        st.code("python main.py", language="bash")
        st.caption("Start all honeypot servers")
    with qa2:
        st.code("python tests/simulate_attack.py", language="bash")
        st.caption("Run attack simulator")
    with qa3:
        st.code("python -m ai.train", language="bash")
        st.caption("Retrain AI model")

    st.markdown("<hr/>", unsafe_allow_html=True)
    st.markdown('<div class="st2">About HoneyShield v3</div>', unsafe_allow_html=True)
    st.markdown("""
    <div style='font-size:.7rem;color:#1a3040;line-height:1.9'>
      <span style='color:#00cfff'>HoneyShield v3</span> — Adaptive Honeypot with AI-Driven Deception<br>
      Real-time fragments · no full-page reload · particle network + hex grid + radar sweep<br>
      <span style='color:#334455'>Python · scikit-learn · Streamlit 1.56 · Plotly · SQLite</span>
    </div>""", unsafe_allow_html=True)
