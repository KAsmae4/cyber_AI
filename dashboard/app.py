"""
app.py — Carte des Cyber Menaces v4.0
Globe 3D WebGL (Three.js) style Kaspersky + Boutons d'action complets
"""

import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import numpy as np
import plotly.graph_objects as go
from pathlib import Path
from datetime import datetime, timedelta
import json, random, subprocess, sys

st.set_page_config(
    page_title="Carte des Cyber Menaces",
    page_icon="🌐", layout="wide",
    initial_sidebar_state="expanded",
)

ROOT      = Path(__file__).parent.parent
CLEAN_DIR = ROOT / "data" / "clean"
RAW_DIR   = ROOT / "data" / "raw"

st.markdown("""
<style>
  [data-testid="stAppViewContainer"]{background:#000a14;color:#c8d8f0;}
  [data-testid="stSidebar"]{background:#00080f;border-right:1px solid #0a3060;}
  [data-testid="stHeader"]{background:transparent;}
  .metric-card{background:rgba(0,20,50,0.8);border:1px solid #0a3060;
    border-radius:4px;padding:12px 16px;text-align:center;}
  .metric-val{font-size:22px;font-weight:700;color:#00ff88;font-family:monospace;}
  .metric-lbl{font-size:9px;color:#55aadd;letter-spacing:2px;margin-top:4px;}
  .section-title{font-size:11px;letter-spacing:3px;color:#00ff88;
    border-bottom:1px solid #0a3060;padding-bottom:6px;margin-bottom:12px;font-family:monospace;}
  .stButton>button{background:rgba(0,255,136,0.08)!important;
    border:1px solid #00ff88!important;color:#00ff88!important;
    font-family:monospace!important;letter-spacing:1px!important;font-size:12px!important;}
  .action-btn>button{background:rgba(0,180,255,0.08)!important;
    border:1px solid #0af!important;color:#0af!important;
    font-family:monospace!important;width:100%!important;}
  .danger-btn>button{background:rgba(255,60,60,0.08)!important;
    border:1px solid #f44!important;color:#f44!important;
    font-family:monospace!important;width:100%!important;}
</style>
""", unsafe_allow_html=True)

# ── Données ────────────────────────────────────────────────────────────────────

@st.cache_data(ttl=120)
def load_realtime_data():
    import requests as _req
    rows, H = [], {"User-Agent":"Mozilla/5.0 (CyberResearch/1.0)"}
    try:
        r = _req.post("https://urlhaus-api.abuse.ch/v1/urls/recent/",
                      data={"limit":200}, headers=H, timeout=12)
        for e in r.json().get("urls",[]):
            cc=(e.get("country") or "OT").upper().strip()
            rows.append({"source":"urlhaus","attack_type":"malware",
                "timestamp":e.get("date_added",""),
                "src_country":cc if(len(cc)==2 and cc.isalpha())else"OT",
                "dst_country":"US","src_ip":e.get("host",""),"dst_ip":"",
                "severity":"high","port":80,"malware_family":e.get("threat",""),
                "target_sector":"Technologie","blocked":False,"packets":0,"bytes":0})
    except: pass
    try:
        r = _req.get("https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
                     headers=H, timeout=12)
        for line in r.text.splitlines():
            if line.startswith("#") or not line.strip(): continue
            p=line.split(",")
            if len(p)<4: continue
            cc=(p[4].strip().upper() if len(p)>4 else "OT") or "OT"
            rows.append({"source":"feodo","attack_type":"botnet",
                "timestamp":p[2].strip() if len(p)>2 else "",
                "src_country":cc if(len(cc)==2 and cc.isalpha())else"OT",
                "dst_country":"US","src_ip":p[0].strip(),"dst_ip":"",
                "severity":"critical","port":int(p[1]) if p[1].strip().isdigit() else 443,
                "malware_family":p[3].strip() if len(p)>3 else "",
                "target_sector":"Finance","blocked":False,"packets":0,"bytes":0})
    except: pass
    return pd.DataFrame(rows) if rows else pd.DataFrame()

@st.cache_data(ttl=60)
def load_data():
    random.seed(int(datetime.now().strftime("%H%M"))//5)
    types=["exploit","ddos","malware","phishing","ransomware","bruteforce","sqli","xss"]
    psrc=["RU","CN","US","IR","KP","UA","BR","IN","DE","FR","NL","PL","TR","ID","NG"]
    pdst=["US","DE","GB","FR","JP","AU","CA","NL","KR","IT","ES","CH","SG","MA","SA"]
    fam=["Emotet","TrickBot","QakBot","Cobalt Strike","Ryuk","LockBit","BlackCat"]
    sec=["Finance","Santé","Gouvernement","Énergie","Commerce","Éducation","Technologie"]
    sev=["low","medium","high","critical"]; sw=[0.2,0.4,0.25,0.15]
    sim=[]; base=datetime.now()
    for i in range(420):
        at=random.choice(types)
        ts=base-timedelta(hours=random.randint(0,72),minutes=random.randint(0,59))
        sim.append({"source":"simulated","attack_type":at,
            "timestamp":ts.strftime("%Y-%m-%d %H:%M:%S"),
            "src_country":random.choice(psrc),"dst_country":random.choice(pdst),
            "src_ip":f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}",
            "dst_ip":f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}",
            "port":random.choice([80,443,22,3389,8080,445,3306]),
            "malware_family":random.choice(fam) if at in["malware","ransomware"]else"",
            "target_sector":random.choice(sec),
            "severity":random.choices(sev,weights=sw)[0],
            "packets":random.randint(100,500000) if at=="ddos" else random.randint(1,50),
            "bytes":random.randint(1000,50_000_000),"blocked":random.choice([True,False])})
    df=pd.DataFrame(sim)
    dl=load_realtime_data()
    df=pd.concat([dl,df],ignore_index=True) if not dl.empty else df
    df["timestamp"]=pd.to_datetime(df["timestamp"],errors="coerce").fillna(pd.Timestamp.now())
    for c in["src_country","dst_country"]:
        df[c]=df[c].astype(str).str.upper().str.strip()
        df[c]=df[c].apply(lambda x:x if(len(x)==2 and x.isalpha())else"OT")
    df["attack_type"]=df["attack_type"].str.lower()
    V={"exploit","ddos","malware","phishing","ransomware","bruteforce","sqli","xss","botnet","unknown"}
    df["attack_type"]=df["attack_type"].apply(lambda x:x if x in V else"unknown")
    df["attack_pair"]=df["src_country"]+"→"+df["dst_country"]
    CLEAN_DIR.mkdir(parents=True,exist_ok=True)
    df.to_csv(CLEAN_DIR/"clean_threats_latest.csv",index=False)
    return df

COORDS={
    "RU":(55.75,37.61),"CN":(39.91,116.39),"US":(38.89,-77.03),
    "DE":(52.52,13.40),"GB":(51.50,-0.12),"FR":(48.85,2.35),
    "JP":(35.68,139.69),"AU":(-35.28,149.13),"CA":(45.42,-75.69),
    "BR":(-15.78,-47.93),"IN":(28.61,77.21),"KR":(37.56,126.97),
    "NL":(52.37,4.89),"PL":(52.23,21.01),"TR":(39.93,32.85),
    "UA":(50.45,30.52),"IR":(35.69,51.42),"KP":(39.02,125.75),
    "ID":(-6.21,106.84),"IT":(41.90,12.48),"ES":(40.41,-3.70),
    "SE":(59.33,18.06),"CH":(46.94,7.44),"SG":(1.35,103.82),
    "NG":(9.07,7.40),"ZA":(-25.74,28.18),"MX":(19.43,-99.13),
    "AR":(-34.61,-58.38),"SA":(24.68,46.72),"PK":(33.72,73.06),
    "EG":(30.06,31.24),"MA":(33.99,-6.85),
}
COUNTRY_FR={
    "US":"États-Unis","RU":"Russie","CN":"Chine","DE":"Allemagne","GB":"Royaume-Uni",
    "FR":"France","JP":"Japon","AU":"Australie","CA":"Canada","BR":"Brésil",
    "IN":"Inde","KR":"Corée du Sud","NL":"Pays-Bas","PL":"Pologne","TR":"Turquie",
    "UA":"Ukraine","IR":"Iran","KP":"Corée du Nord","ID":"Indonésie","IT":"Italie",
    "ES":"Espagne","SG":"Singapour","NG":"Nigéria","ZA":"Afrique du Sud",
    "MX":"Mexique","AR":"Argentine","MA":"Maroc","SA":"Arabie Saoudite",
}
TYPE_COLORS={
    "exploit":"#ff4433","ddos":"#ffaa44","malware":"#dd66ff","phishing":"#33eeff",
    "ransomware":"#ff3388","bruteforce":"#ffdd33","sqli":"#44ff88",
    "xss":"#ff8833","botnet":"#ff6644","unknown":"#667788",
}
TYPE_FR={
    "exploit":"Exploit","ddos":"DDoS","malware":"Maliciel","phishing":"Hameçonnage",
    "ransomware":"Rançongiciel","bruteforce":"Force Brute","sqli":"Injection SQL",
    "xss":"XSS","botnet":"Botnet","unknown":"Inconnu",
}
SEVERITY_FR={"low":"Faible","medium":"Moyen","high":"Élevé","critical":"Critique"}

# ── Globe Three.js ─────────────────────────────────────────────────────────────

def build_globe_html(df):
    sample = df[df["src_country"]!=df["dst_country"]].sample(min(150,len(df)),random_state=42)
    arcs=[]
    for _,row in sample.iterrows():
        sc,dc=row["src_country"],row["dst_country"]
        if sc not in COORDS or dc not in COORDS: continue
        arcs.append({
            "slat":COORDS[sc][0],"slon":COORDS[sc][1],
            "dlat":COORDS[dc][0],"dlon":COORDS[dc][1],
            "color":TYPE_COLORS.get(row["attack_type"],"#ffffff"),
            "type":TYPE_FR.get(row["attack_type"],row["attack_type"]),
            "src":COUNTRY_FR.get(sc,sc),"dst":COUNTRY_FR.get(dc,dc),
        })
    total=len(df)
    type_counts=df["attack_type"].value_counts()
    type_list=[{"type":TYPE_FR.get(t,t),"count":int(c),"color":TYPE_COLORS.get(t,"#fff")}
               for t,c in type_counts.items()]
    top_src=df["src_country"].value_counts().head(5)
    top_src_list=[{"cc":cc,"nom":COUNTRY_FR.get(cc,cc),"count":int(c)}
                  for cc,c in top_src.items()]
    coords_js=json.dumps({k: list(v) for k,v in COORDS.items()})
    arcs_js=json.dumps(arcs)
    stats_js=json.dumps({"total":total,"types":type_list,"top_src":top_src_list})

    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<style>
*{{margin:0;padding:0;box-sizing:border-box;}}
body{{background:#000a14;overflow:hidden;font-family:'Courier New',monospace;color:#c8d8f0;}}
#c{{display:block;cursor:grab;}}
#c:active{{cursor:grabbing;}}
#panel{{position:absolute;top:12px;left:12px;width:200px;
  background:rgba(0,8,20,0.88);border:1px solid #0a3060;border-radius:4px;padding:12px;}}
#panel h2{{color:#00ff88;font-size:12px;letter-spacing:3px;margin-bottom:8px;
  border-bottom:1px solid #0a3060;padding-bottom:5px;}}
.sr{{display:flex;justify-content:space-between;margin:3px 0;font-size:11px;}}
.sl{{color:#55aadd;}}.sv{{color:#00ff88;font-weight:bold;}}
.tr{{display:flex;align-items:center;gap:5px;margin:2px 0;}}
.td{{width:7px;height:7px;border-radius:50%;flex-shrink:0;}}
.tl{{flex:1;color:#9bc;font-size:10px;}}.tc{{color:#fff;font-size:10px;}}
#badge{{position:absolute;top:12px;right:12px;background:rgba(0,255,136,0.1);
  border:1px solid #00ff88;color:#00ff88;font-size:9px;padding:3px 8px;
  border-radius:2px;letter-spacing:2px;animation:pulse 2s infinite;}}
@keyframes pulse{{0%,100%{{opacity:1;}}50%{{opacity:0.4;}}}}
#hint{{position:absolute;bottom:68px;right:12px;font-size:9px;color:#345;letter-spacing:1px;}}
#bottom{{position:absolute;bottom:0;left:0;right:0;height:58px;
  background:rgba(0,5,14,0.92);border-top:1px solid #0a2040;
  display:flex;align-items:stretch;}}
.bs{{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;
  border-right:1px solid #0a2040;cursor:pointer;transition:background 0.2s;}}
.bs:hover{{background:rgba(0,255,136,0.05);}}
.bv{{font-size:13px;font-weight:bold;}}.bl{{font-size:8px;letter-spacing:1px;margin-top:2px;}}
#tooltip{{position:absolute;background:rgba(0,8,22,0.95);border:1px solid #00ff88;
  border-radius:3px;padding:6px 10px;font-size:10px;pointer-events:none;
  display:none;z-index:50;max-width:180px;}}
</style>
</head><body>
<canvas id="c"></canvas>
<div id="panel">
  <h2>⬡ MENACES LIVE</h2>
  <div class="sr"><span class="sl">TOTAL</span><span class="sv" id="s-total">—</span></div>
  <div class="sr"><span class="sl">ACTIVES</span><span class="sv" id="s-act">—</span></div>
  <div style="margin:8px 0 4px;font-size:9px;color:#55aadd;letter-spacing:2px;">TYPES</div>
  <div id="tlist"></div>
  <div style="margin:8px 0 4px;font-size:9px;color:#55aadd;letter-spacing:2px;">TOP SOURCES</div>
  <div id="slist"></div>
</div>
<div id="badge">🟢 LIVE</div>
<div id="hint">GLISSER pour tourner • MOLETTE pour zoomer</div>
<div id="bottom"></div>
<div id="tooltip"></div>

<script>
const ARCS={arcs_js};
const STATS={stats_js};

// ── Canvas & resize ────────────────────────────────────────────────────────────
const cv=document.getElementById('c');
const ctx=cv.getContext('2d');
const BOT=58;
function rsz(){{ cv.width=window.innerWidth; cv.height=window.innerHeight-BOT; }}
rsz(); window.addEventListener('resize',rsz);

// ── State ──────────────────────────────────────────────────────────────────────
let rotY=0.5, rotX=0.25, zoom=1, drag=false, autoRot=true;
let lastX,lastY,frameN=0;

// ── 3D helpers ─────────────────────────────────────────────────────────────────
const PI=Math.PI, RAD=PI/180;
function ll2v(lat,lon){{
  const f=(90-lat)*RAD, t=(lon+180)*RAD;
  return [-Math.sin(f)*Math.cos(t), Math.cos(f), Math.sin(f)*Math.sin(t)];
}}
function rot(v,rx,ry){{
  let [x,y,z]=v;
  let x1=x*Math.cos(ry)+z*Math.sin(ry), z1=-x*Math.sin(ry)+z*Math.cos(ry);
  let y2=y*Math.cos(rx)-z1*Math.sin(rx), z2=y*Math.sin(rx)+z1*Math.cos(rx);
  return [x1,y2,z2];
}}
function R(){{ return Math.min(cv.width,cv.height)*0.36*zoom; }}
function proj([x,y,z]){{
  const r=R(), k=2.6/(2.6+z);
  return [cv.width*0.52+x*r*k, cv.height*0.5-y*r*k, z, k];
}}

// ── Stars ──────────────────────────────────────────────────────────────────────
const STARS=Array.from({{length:260}},()=>([
  Math.random(),Math.random(),Math.random()*1.3+0.2,Math.random()*0.5+0.1
]));
function drawStars(){{
  for(const[fx,fy,r,a] of STARS){{
    ctx.beginPath();
    ctx.arc(fx*cv.width,fy*cv.height,r,0,2*PI);
    ctx.fillStyle=`rgba(200,220,255,${{a}})`; ctx.fill();
  }}
}}

// ── Globe body ─────────────────────────────────────────────────────────────────
function drawGlobe(){{
  const r=R(), cx=cv.width*0.52, cy=cv.height*0.5;

  // Deep glow
  let g=ctx.createRadialGradient(cx,cy,r*0.6,cx,cy,r*1.5);
  g.addColorStop(0,'rgba(0,0,0,0)');
  g.addColorStop(0.6,'rgba(0,40,120,0.04)');
  g.addColorStop(1,'rgba(0,0,0,0)');
  ctx.beginPath(); ctx.arc(cx,cy,r*1.5,0,2*PI);
  ctx.fillStyle=g; ctx.fill();

  // Ocean sphere
  g=ctx.createRadialGradient(cx-r*0.3,cy-r*0.3,r*0.05,cx,cy,r);
  g.addColorStop(0,'#112a44');
  g.addColorStop(0.6,'#071c35');
  g.addColorStop(1,'#030e1c');
  ctx.beginPath(); ctx.arc(cx,cy,r,0,2*PI);
  ctx.fillStyle=g; ctx.fill();
}}

// ── Grid ───────────────────────────────────────────────────────────────────────
function drawGrid(){{
  ctx.strokeStyle='rgba(0,120,220,0.09)'; ctx.lineWidth=0.4;
  for(let lon=-180;lon<=180;lon+=20){{
    ctx.beginPath(); let f=true;
    for(let lat=-88;lat<=88;lat+=3){{
      const v=rot(ll2v(lat,lon),rotX,rotY);
      if(v[2]<0){{f=true;continue;}}
      const[px,py]=proj(v);
      f?ctx.moveTo(px,py):ctx.lineTo(px,py); f=false;
    }}
    ctx.stroke();
  }}
  for(let lat=-80;lat<=80;lat+=20){{
    ctx.beginPath(); let f=true;
    for(let lon=-180;lon<=180;lon+=3){{
      const v=rot(ll2v(lat,lon),rotX,rotY);
      if(v[2]<0){{f=true;continue;}}
      const[px,py]=proj(v);
      f?ctx.moveTo(px,py):ctx.lineTo(px,py); f=false;
    }}
    ctx.stroke();
  }}
}}

// ── Continents (dense point cloud — no glitch) ─────────────────────────────────
// Each continent defined as filled lat/lon bbox + polygon test
// We draw using scanline dot method: stable, no polygon edge glitch
const CONT_POLYS = [
  // North America
  [[70,-140],[72,-95],[60,-65],[47,-53],[26,-80],[15,-88],[8,-77],[9,-79],
   [16,-92],[20,-104],[30,-115],[33,-117],[42,-124],[50,-125],[60,-138],[70,-140]],
  // Greenland
  [[60,-44],[70,-20],[76,-18],[83,-35],[83,-58],[76,-70],[60,-44]],
  // South America
  [[12,-72],[0,-78],[-5,-81],[-18,-70],[-23,-70],[-30,-71],[-40,-63],
   [-55,-67],[-55,-64],[-40,-57],[-23,-43],[-5,-35],[0,-50],[5,-52],[12,-72]],
  // Europe
  [[36,-9],[36,3],[38,15],[37,23],[41,29],[44,35],[47,37],[51,30],[54,18],
   [54,12],[58,8],[63,8],[65,14],[70,20],[71,28],[60,24],[55,21],[50,14],
   [47,8],[43,-2],[40,-8],[36,-9]],
  // Africa
  [[37,10],[37,22],[32,32],[22,37],[11,44],[2,42],[-5,40],[-12,40],
   [-26,33],[-35,26],[-34,18],[-22,14],[-18,12],[-5,8],[5,2],[4,-8],
   [5,-5],[15,-17],[20,-17],[28,-13],[37,-8],[37,10]],
  // Asia
  [[70,30],[72,55],[72,80],[68,100],[62,140],[54,142],[44,132],[38,128],
   [35,121],[22,114],[10,104],[1,104],[5,100],[10,98],[20,90],[22,88],
   [22,80],[28,77],[38,70],[30,62],[22,58],[12,44],[22,37],[32,32],
   [37,22],[47,37],[51,30],[54,18],[54,36],[60,28],[65,30],[70,30]],
  // Japan
  [[31,130],[34,131],[36,136],[38,141],[44,142],[44,140],[38,140],[35,136],[31,130]],
  // Australia
  [[-16,122],[-14,132],[-12,137],[-12,142],[-16,146],[-24,153],
   [-32,153],[-38,146],[-38,140],[-32,115],[-22,114],[-16,122]],
  // UK
  [[50,-5],[51,1],[55,2],[58,-3],[58,-5],[55,-6],[53,-5],[51,-5],[50,-5]],
  // Indonesia
  [[-6,106],[-7,108],[-8,115],[-8,118],[-5,120],[-1,120],[1,118],[0,110],[-6,106]],
  // Madagascar
  [[-12,49],[-16,50],[-25,44],[-26,44],[-24,44],[-12,49]],
  // New Zealand
  [[-34,172],[-36,174],[-44,170],[-46,168],[-42,172],[-38,176],[-34,172]],
];

// Point-in-polygon test
function pip(lat,lon,poly){{
  let inside=false;
  for(let i=0,j=poly.length-1;i<poly.length;j=i++){{
    const[yi,xi]=poly[i],[yj,xj]=poly[j];
    if(((yi>lat)!=(yj>lat))&&(lon<(xj-xi)*(lat-yi)/(yj-yi)+xi)) inside=!inside;
  }}
  return inside;
}}

// Pre-compute continent points once (stable set)
const CONT_PTS=[];
for(const poly of CONT_POLYS){{
  // bounding box
  let minLat=90,maxLat=-90,minLon=180,maxLon=-180;
  for(const[la,lo] of poly){{
    if(la<minLat)minLat=la; if(la>maxLat)maxLat=la;
    if(lo<minLon)minLon=lo; if(lo>maxLon)maxLon=lo;
  }}
  const pts=[];
  for(let la=minLat;la<=maxLat;la+=1.1){{
    for(let lo=minLon;lo<=maxLon;lo+=1.1){{
      if(pip(la,lo,poly)) pts.push(ll2v(la,lo));
    }}
  }}
  CONT_PTS.push(pts);
}}

function drawContinents(){{
  const r=R(), cx=cv.width*0.52, cy=cv.height*0.5;
  ctx.save();
  ctx.beginPath(); ctx.arc(cx,cy,r,0,2*PI); ctx.clip();
  for(const pts of CONT_PTS){{
    for(const raw of pts){{
      const v=rot(raw,rotX,rotY);
      if(v[2]<0.05) continue;
      const[px,py,,k]=proj(v);
      const sz=Math.max(1,k*1.8);
      ctx.fillStyle='rgba(45,105,55,0.82)';
      ctx.fillRect(px-sz/2,py-sz/2,sz,sz);
    }}
  }}
  ctx.restore();
}}

// ── Atmosphere ─────────────────────────────────────────────────────────────────
function drawAtmo(){{
  const r=R(), cx=cv.width*0.52, cy=cv.height*0.5;
  let g=ctx.createRadialGradient(cx,cy,r*0.9,cx,cy,r*1.12);
  g.addColorStop(0,'rgba(0,120,255,0)');
  g.addColorStop(0.5,'rgba(0,160,255,0.2)');
  g.addColorStop(1,'rgba(0,80,200,0)');
  ctx.beginPath(); ctx.arc(cx,cy,r*1.12,0,2*PI);
  ctx.fillStyle=g; ctx.fill();
  // rim
  ctx.beginPath(); ctx.arc(cx,cy,r,0,2*PI);
  ctx.strokeStyle='rgba(0,140,255,0.4)'; ctx.lineWidth=1.5; ctx.stroke();
}}

// ── Country dots ───────────────────────────────────────────────────────────────
const CDOTS={coords_js};
function drawDots(){{
  const r=R(), cx=cv.width*0.52, cy=cv.height*0.5;
  ctx.save(); ctx.beginPath(); ctx.arc(cx,cy,r,0,2*PI); ctx.clip();
  for(const[cc,[la,lo]] of Object.entries(CDOTS)){{
    const v=rot(ll2v(la,lo),rotX,rotY);
    if(v[2]<0.05) continue;
    const[px,py,,k]=proj(v);
    // pulse ring
    ctx.beginPath(); ctx.arc(px,py,6*k,0,2*PI);
    ctx.fillStyle='rgba(0,255,136,0.12)'; ctx.fill();
    // dot
    ctx.beginPath(); ctx.arc(px,py,3*k,0,2*PI);
    ctx.fillStyle='#00ff88'; ctx.fill();
    // label
    ctx.font=`${{Math.max(7,9*k)}}px Courier New`;
    ctx.fillStyle='rgba(0,255,200,0.8)';
    ctx.fillText(cc,px+5*k,py-3*k);
  }}
  ctx.restore();
}}

// ── Arc particles ──────────────────────────────────────────────────────────────
let parts=[];
function spawnArc(){{
  if(!ARCS.length) return;
  const a=ARCS[Math.floor(Math.random()*ARCS.length)];
  parts.push({{a,t:Math.random()*0.3,spd:0.005+Math.random()*0.007}});
}}
for(let i=0;i<40;i++) spawnArc();

function bez(s,c,e,t){{
  const m=1-t;
  return [m*m*s[0]+2*m*t*c[0]+t*t*e[0],
          m*m*s[1]+2*m*t*c[1]+t*t*e[1],
          m*m*s[2]+2*m*t*c[2]+t*t*e[2]];
}}

function drawArcs(){{
  parts=parts.filter(p=>p.t<=1.02);
  if(Math.random()<0.06) spawnArc();

  for(const p of parts){{
    p.t+=p.spd;
    const a=p.a;
    const sv=ll2v(a.slat,a.slon), ev=ll2v(a.dlat,a.dlon);
    const mx=(sv[0]+ev[0])/2, my=(sv[1]+ev[1])/2, mz=(sv[2]+ev[2])/2;
    const ml=Math.sqrt(mx*mx+my*my+mz*mz)||1;
    const lift=1.45+Math.hypot(sv[0]-ev[0],sv[1]-ev[1],sv[2]-ev[2])*0.35;
    const cv2=[mx/ml*lift, my/ml*lift, mz/ml*lift];

    const te=Math.min(p.t,1), ts=Math.max(0,te-0.3);
    const steps=35;
    const hexA=a.color.replace('#','');
    const rr=parseInt(hexA.slice(0,2),16);
    const gg=parseInt(hexA.slice(2,4),16);
    const bb=parseInt(hexA.slice(4,6),16);

    for(let i=0;i<steps;i++){{
      const ta=ts+(te-ts)*i/steps, tb=ts+(te-ts)*(i+1)/steps;
      const pa=rot(bez(sv,cv2,ev,ta),rotX,rotY);
      const pb=rot(bez(sv,cv2,ev,tb),rotX,rotY);
      if(pa[2]<-0.2||pb[2]<-0.2) continue;
      const[ax,ay]=proj(pa), [bx,by]=proj(pb);
      const al=i/steps*0.9;
      ctx.beginPath(); ctx.moveTo(ax,ay); ctx.lineTo(bx,by);
      ctx.strokeStyle=`rgba(${{rr}},${{gg}},${{bb}},${{al}})`;
      ctx.lineWidth=1.4; ctx.stroke();
    }}
    // tip dot
    if(p.t<=1){{
      const tip=rot(bez(sv,cv2,ev,Math.min(p.t,1)),rotX,rotY);
      if(tip[2]>-0.05){{
        const[tx,ty]=proj(tip);
        ctx.beginPath(); ctx.arc(tx,ty,3.5,0,2*PI);
        ctx.fillStyle=a.color; ctx.fill();
        ctx.beginPath(); ctx.arc(tx,ty,7,0,2*PI);
        ctx.fillStyle=`rgba(${{rr}},${{gg}},${{bb}},0.3)`; ctx.fill();
      }}
    }}
  }}
}}

// ── UI ─────────────────────────────────────────────────────────────────────────
function updateUI(){{
  document.getElementById('s-total').textContent=STATS.total.toLocaleString();
  document.getElementById('s-act').textContent=parts.length;
  document.getElementById('tlist').innerHTML=
    STATS.types.slice(0,6).map(t=>
      `<div class="tr"><div class="td" style="background:${{t.color}}"></div>
       <span class="tl">${{t.type}}</span><span class="tc">${{t.count}}</span></div>`
    ).join('');
  document.getElementById('slist').innerHTML=
    STATS.top_src.map(s=>
      `<div class="sr"><span class="sl">${{s.nom}}</span>
       <span class="sv">${{s.count}}</span></div>`
    ).join('');
  document.getElementById('bottom').innerHTML=
    STATS.types.slice(0,8).map(t=>
      `<div class="bs">
        <div class="bv" style="color:${{t.color}}">${{t.count.toLocaleString()}}</div>
        <div class="bl" style="color:${{t.color}}">${{t.type.toUpperCase()}}</div>
       </div>`
    ).join('');
}}

// ── Mouse / Touch ──────────────────────────────────────────────────────────────
cv.addEventListener('mousedown',e=>{{drag=true;lastX=e.clientX;lastY=e.clientY;autoRot=false;}});
cv.addEventListener('mousemove',e=>{{
  if(!drag) return;
  rotY+=(e.clientX-lastX)*0.005; rotX+=(e.clientY-lastY)*0.003;
  rotX=Math.max(-1.3,Math.min(1.3,rotX));
  lastX=e.clientX; lastY=e.clientY;
}});
cv.addEventListener('mouseup',()=>drag=false);
cv.addEventListener('mouseleave',()=>drag=false);
cv.addEventListener('wheel',e=>{{
  zoom*=e.deltaY>0?0.92:1.08; zoom=Math.max(0.5,Math.min(2.5,zoom));
  e.preventDefault();
}},{{passive:false}});
// Touch
let t0=null;
cv.addEventListener('touchstart',e=>{{t0=e.touches[0];autoRot=false;}},{{passive:true}});
cv.addEventListener('touchmove',e=>{{
  if(!t0) return;
  const t=e.touches[0];
  rotY+=(t.clientX-t0.clientX)*0.005; rotX+=(t.clientY-t0.clientY)*0.003;
  rotX=Math.max(-1.3,Math.min(1.3,rotX)); t0=t;
}},{{passive:true}});
cv.addEventListener('dblclick',()=>autoRot=!autoRot);

// ── Main loop ──────────────────────────────────────────────────────────────────
function loop(){{
  ctx.clearRect(0,0,cv.width,cv.height);
  ctx.fillStyle='#000a14'; ctx.fillRect(0,0,cv.width,cv.height);
  drawStars();
  drawGlobe();
  drawGrid();
  drawContinents();
  drawAtmo();
  drawArcs();
  drawDots();
  if(autoRot) rotY+=0.003;
  frameN++;
  if(frameN%90===0) updateUI();
  requestAnimationFrame(loop);
}}
updateUI(); loop();
</script></body></html>"""

# ── Graphiques Plotly ──────────────────────────────────────────────────────────

DARK=dict(paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,10,30,0.6)",
          font=dict(color="#9bc",size=11,family="Courier New"),
          margin=dict(l=10,r=10,t=36,b=10))

def h2r(h,a=0.13):
    h=h.lstrip("#"); return f"rgba({int(h[0:2],16)},{int(h[2:4],16)},{int(h[4:6],16)},{a})"

def make_bar(df):
    c=df["attack_type"].value_counts().reset_index(); c.columns=["t","n"]
    c["l"]=c["t"].map(TYPE_FR).fillna(c["t"]); c["cl"]=c["t"].map(TYPE_COLORS).fillna("#667788")
    fig=go.Figure(go.Bar(x=c["l"],y=c["n"],marker=dict(color=c["cl"],line=dict(width=0)),
        text=c["n"],textposition="outside",textfont=dict(color="#9bc",size=10)))
    fig.update_layout(**DARK,title="Attaques par Type",
        xaxis=dict(showgrid=False,tickfont=dict(color="#9bc",size=9)),
        yaxis=dict(gridcolor="#0a2040"),height=300)
    return fig

def make_pie(df):
    c=df["attack_type"].value_counts()
    fig=go.Figure(go.Pie(labels=[TYPE_FR.get(t,t) for t in c.index],values=c.values,
        marker=dict(colors=[TYPE_COLORS.get(t,"#667788") for t in c.index],
                    line=dict(color="#050a14",width=2)),
        hole=0.45,textinfo="label+percent",textfont=dict(color="#c8d8f0",size=10)))
    fig.update_layout(**DARK,title="Répartition des Types",showlegend=False,height=300)
    return fig

def make_timeseries(df):
    if "timestamp" not in df.columns: return go.Figure()
    ts=df.copy(); ts["hr"]=ts["timestamp"].dt.floor("h")
    g=ts.groupby(["hr","attack_type"]).size().reset_index(name="n")
    fig=go.Figure()
    for at,grp in g.groupby("attack_type"):
        col=TYPE_COLORS.get(at,"#667788")
        fig.add_trace(go.Scatter(x=grp["hr"],y=grp["n"],name=TYPE_FR.get(at,at),
            mode="lines",line=dict(color=col,width=1.5),
            fill="tozeroy",fillcolor=h2r(col)))
    fig.update_layout(**DARK,title="Chronologie des Attaques",
        xaxis=dict(gridcolor="#0a2040"),yaxis=dict(gridcolor="#0a2040"),
        legend=dict(bgcolor="rgba(0,0,0,0)",font=dict(color="#9bc",size=10)),height=280)
    return fig

def make_severity(df):
    o=["low","medium","high","critical"]; l=[SEVERITY_FR[s] for s in o]
    c=["#0055cc","#ffaa44","#ff4433","#ff0044"]
    v=df["severity"].value_counts().reindex(o,fill_value=0)
    fig=go.Figure(go.Bar(x=l,y=v.values,marker=dict(color=c),
        text=v.values,textposition="outside",textfont=dict(color="#9bc",size=10)))
    fig.update_layout(**DARK,title="Distribution par Sévérité",
        xaxis=dict(showgrid=False,tickfont=dict(color="#9bc")),
        yaxis=dict(gridcolor="#0a2040"),height=260)
    return fig

def make_routes(df,n=10):
    if "attack_pair" not in df.columns: return go.Figure()
    top=df["attack_pair"].value_counts().head(n).reset_index(); top.columns=["p","n"]
    fig=go.Figure(go.Bar(y=top["p"][::-1],x=top["n"][::-1],orientation="h",
        marker=dict(color=top["n"][::-1],colorscale=[[0,"#0a3060"],[1,"#00ff88"]]),
        text=top["n"][::-1],textposition="outside",textfont=dict(color="#9bc",size=10)))
    fig.update_layout(**DARK,title=f"Top {n} Routes d'Attaque",
        xaxis=dict(gridcolor="#0a2040"),
        yaxis=dict(showgrid=False,tickfont=dict(color="#9bc",size=10)),height=360)
    return fig

def make_heatmap(df):
    if not {"src_country","dst_country"}.issubset(df.columns): return go.Figure()
    top5s=df["src_country"].value_counts().head(8).index.tolist()
    top5d=df["dst_country"].value_counts().head(8).index.tolist()
    mat=pd.crosstab(df["src_country"],df["dst_country"])
    mat=mat.reindex(index=top5s,columns=top5d,fill_value=0)
    fig=go.Figure(go.Heatmap(z=mat.values,x=[COUNTRY_FR.get(c,c) for c in mat.columns],
        y=[COUNTRY_FR.get(c,c) for c in mat.index],
        colorscale=[[0,"#000a14"],[0.3,"#0a3060"],[0.7,"#0080ff"],[1,"#ff4433"]],
        hoverongaps=False))
    fig.update_layout(**DARK,title="Matrice Source → Cible",
        xaxis=dict(tickfont=dict(color="#9bc",size=9)),
        yaxis=dict(tickfont=dict(color="#9bc",size=9)),height=320)
    return fig

# ── Sidebar ────────────────────────────────────────────────────────────────────

def run_scraper_live():
    sys.path.insert(0,str(ROOT))
    try:
        from scraper.scraper import run_scraper
        with st.spinner("🔍 Scraping URLhaus + Feodo Tracker..."):
            meta=run_scraper(use_live=True)
        st.success(f"✅ {meta.get('total_records',0)} enregistrements collectés!")
    except Exception as e:
        st.warning(f"Scraper non disponible — {e}")

def run_cleaner_pipeline():
    sys.path.insert(0,str(ROOT))
    try:
        from cleaner.cleaner import run_pipeline
        with st.spinner("🧹 Nettoyage & prétraitement des données..."):
            result=run_pipeline()
        st.success(f"✅ {result.get('rows',0)} lignes propres exportées!")
    except Exception as e:
        st.warning(f"Cleaner non disponible — {e}")

def render_sidebar(df):
    st.sidebar.markdown("## ⬡ FILTRES")
    all_t=sorted(df["attack_type"].unique().tolist()) if "attack_type" in df.columns else []
    sel_t=st.sidebar.multiselect("Types d'attaque",options=all_t,default=all_t,
        format_func=lambda x:TYPE_FR.get(x,x))
    sel_s=st.sidebar.multiselect("Sévérité",
        options=["low","medium","high","critical"],
        default=["low","medium","high","critical"],
        format_func=lambda x:SEVERITY_FR.get(x,x))
    sel_c=[]
    if "src_country" in df.columns:
        top=df["src_country"].value_counts().head(20).index.tolist()
        sel_c=st.sidebar.multiselect("Pays sources",options=top,default=top,
            format_func=lambda x:COUNTRY_FR.get(x,x))
    dr=[]
    if "timestamp" in df.columns:
        dr=st.sidebar.date_input("Période",[df["timestamp"].min().date(),
                                             df["timestamp"].max().date()])
    # ── Actions ────────────────────────────────────────────────────────────────
    st.sidebar.divider()
    st.sidebar.markdown("## ⬡ ACTIONS PIPELINE")

    col1,col2=st.sidebar.columns(2)
    with col1:
        if st.button("🔍 Scraper",help="Lance le scraping URLhaus + Feodo Tracker",use_container_width=True):
            run_scraper_live(); st.cache_data.clear(); st.rerun()
    with col2:
        if st.button("🧹 Nettoyer",help="Lance le pipeline de nettoyage Pandas",use_container_width=True):
            run_cleaner_pipeline(); st.cache_data.clear(); st.rerun()

    col3,col4=st.sidebar.columns(2)
    with col3:
        if st.button("🔄 Rafraîchir",help="Recharge toutes les données",use_container_width=True):
            st.cache_data.clear(); st.rerun()
    with col4:
        if st.button("📊 Rapport",help="Génère le rapport de validation",use_container_width=True):
            latest=CLEAN_DIR/"clean_threats_latest.csv"
            if latest.exists():
                df2=pd.read_csv(latest)
                st.sidebar.success(f"📋 {len(df2)} lignes | {df2['attack_type'].nunique()} types | {df2.isnull().sum().sum()} nulls")
            else:
                st.sidebar.warning("Aucune donnée propre trouvée")

    if st.sidebar.button("⬇ Exporter CSV Propre",use_container_width=True):
        latest=CLEAN_DIR/"clean_threats_latest.csv"
        if latest.exists():
            data=open(latest,"rb").read()
            st.sidebar.download_button("💾 Télécharger",data=data,
                file_name=f"menaces_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
                mime="text/csv",use_container_width=True)
        else:
            st.sidebar.warning("Lancez d'abord le scraper")

    if st.sidebar.button("🗑️ Vider le cache",use_container_width=True):
        st.cache_data.clear()
        st.sidebar.success("Cache vidé!")

    st.sidebar.divider()
    st.sidebar.markdown("""
**📡 Sources de données**
- [URLhaus](https://urlhaus.abuse.ch) — URLs malveillantes live
- [Feodo Tracker](https://feodotracker.abuse.ch) — IPs botnets C2
- Données simulées — enrichissement local
""")
    return sel_t,sel_s,sel_c,dr

def apply_filters(df,sel_t,sel_s,sel_c,dr):
    if "attack_type" in df.columns and sel_t: df=df[df["attack_type"].isin(sel_t)]
    if "severity" in df.columns and sel_s: df=df[df["severity"].isin(sel_s)]
    if "src_country" in df.columns and sel_c: df=df[df["src_country"].isin(sel_c)]
    if "timestamp" in df.columns and len(dr)==2:
        df=df[df["timestamp"].dt.date.between(dr[0],dr[1])]
    return df

# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    st.markdown("""
    <div style="display:flex;align-items:center;gap:16px;padding:8px 0 14px;
    border-bottom:1px solid #0a3060;margin-bottom:16px">
      <span style="font-size:20px;letter-spacing:4px;color:#00ff88;
      font-family:monospace;font-weight:bold">⬡ CARTE DES CYBER MENACES</span>
      <span style="font-size:9px;color:#3af;letter-spacing:2px;">
      🟢 TEMPS RÉEL — URLHAUS + FEODO TRACKER + DONNÉES SIMULÉES</span>
    </div>""", unsafe_allow_html=True)

    with st.spinner("🔄 Chargement des données..."):
        df=load_data()
    if df.empty:
        st.error("Aucune donnée."); return

    sel_t,sel_s,sel_c,dr=render_sidebar(df)
    df=apply_filters(df,sel_t,sel_s,sel_c,dr)
    if df.empty:
        st.warning("Aucune donnée ne correspond aux filtres."); return

    total=len(df)
    critical=int(df["severity"].eq("critical").sum()) if "severity" in df.columns else 0
    n_src=df["src_country"].nunique() if "src_country" in df.columns else 0
    n_tgt=df["dst_country"].nunique() if "dst_country" in df.columns else 0
    blocked=int(df["blocked"].sum()) if "blocked" in df.columns else 0
    top_type=TYPE_FR.get(df["attack_type"].mode()[0],"—") if len(df) else "—"
    live_count=len(df[df["source"].isin(["urlhaus","feodo"])]) if "source" in df.columns else 0

    # KPIs
    c1,c2,c3,c4,c5,c6,c7=st.columns(7)
    for col,val,lbl in [
        (c1,f"{total:,}","TOTAL"),
        (c2,str(critical),"CRITIQUES"),
        (c3,str(n_src),"SRC PAYS"),
        (c4,str(n_tgt),"DST PAYS"),
        (c5,f"{blocked/total*100:.0f}%","BLOQUÉS"),
        (c6,top_type[:8].upper(),"MENACE #1"),
        (c7,str(live_count),"🟢 LIVE"),
    ]:
        col.markdown(f"""<div class="metric-card">
          <div class="metric-val">{val}</div>
          <div class="metric-lbl">{lbl}</div></div>""", unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ── Globe 3D ──────────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">⬡ GLOBE 3D — CYBER MENACES EN TEMPS RÉEL (GLISSER POUR TOURNER • MOLETTE POUR ZOOMER)</div>',
                unsafe_allow_html=True)
    components.html(build_globe_html(df), height=640, scrolling=False)

    # ── Chronologie ───────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">⬡ CHRONOLOGIE DES ATTAQUES</div>', unsafe_allow_html=True)
    st.plotly_chart(make_timeseries(df), use_container_width=True)

    # ── Analyse ───────────────────────────────────────────────────────────────
    st.markdown('<div class="section-title">⬡ ANALYSE DES ATTAQUES</div>', unsafe_allow_html=True)
    a1,a2,a3=st.columns(3)
    a1.plotly_chart(make_bar(df), use_container_width=True)
    a2.plotly_chart(make_pie(df), use_container_width=True)
    a3.plotly_chart(make_severity(df), use_container_width=True)

    # ── Heatmap + Routes ──────────────────────────────────────────────────────
    st.markdown('<div class="section-title">⬡ MATRICE & ROUTES D\'ATTAQUE</div>', unsafe_allow_html=True)
    h1,h2=st.columns(2)
    h1.plotly_chart(make_heatmap(df), use_container_width=True)
    h2.plotly_chart(make_routes(df,8), use_container_width=True)

    # ── Top pays + données brutes ─────────────────────────────────────────────
    st.markdown('<div class="section-title">⬡ CLASSEMENTS & DONNÉES</div>', unsafe_allow_html=True)
    t1,t2=st.columns(2)
    if "src_country" in df.columns:
        ts=(df["src_country"].value_counts().head(8)
            .rename_axis("Code").reset_index(name="Attaques"))
        ts["Pays"]=ts["Code"].map(COUNTRY_FR).fillna(ts["Code"])
        ts["Part %"]=(ts["Attaques"]/total*100).round(1).astype(str)+"%"
        t1.markdown("**🔴 Top Pays Sources**")
        t1.dataframe(ts[["Code","Pays","Attaques","Part %"]],
                     use_container_width=True,hide_index=True)
    if "dst_country" in df.columns:
        td=(df["dst_country"].value_counts().head(8)
            .rename_axis("Code").reset_index(name="Reçues"))
        td["Pays"]=td["Code"].map(COUNTRY_FR).fillna(td["Code"])
        td["Part %"]=(td["Reçues"]/total*100).round(1).astype(str)+"%"
        t2.markdown("**🔵 Top Pays Ciblés**")
        t2.dataframe(td[["Code","Pays","Reçues","Part %"]],
                     use_container_width=True,hide_index=True)

    with st.expander("📄 Données brutes (200 premières lignes)"):
        dc=[c for c in["timestamp","attack_type","severity","src_country","dst_country",
            "src_ip","port","malware_family","target_sector","blocked"] if c in df.columns]
        st.dataframe(df[dc].head(200), use_container_width=True)
        st.download_button("⬇ Télécharger CSV complet",
            data=df.to_csv(index=False).encode("utf-8"),
            file_name=f"menaces_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
            mime="text/csv")

    st.markdown(f"""<div style="text-align:center;font-size:9px;color:#234;margin-top:20px;
    border-top:1px solid #0a2040;padding-top:10px;letter-spacing:2px">
    CYBER THREAT MAP v4.0 — GLOBE 3D — PIPELINE COMPLET — {total:,} MENACES —
    {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}
    </div>""", unsafe_allow_html=True)

if __name__=="__main__":
    main()