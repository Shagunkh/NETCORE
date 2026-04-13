"""
NETCORE — PowerPoint Presentation Generator
Generates a professional dark-themed PPT from the explained file.
"""
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt
import copy

# ── Color Palette ──────────────────────────────────────────────────────────────
BG_DARK       = RGBColor(0x0A, 0x0E, 0x1A)   # near-black background
BG_CARD       = RGBColor(0x10, 0x18, 0x27)   # card background
CYAN          = RGBColor(0x00, 0xE5, 0xFF)   # NETCORE accent
CYAN_DIM      = RGBColor(0x00, 0x8B, 0xBF)
WHITE         = RGBColor(0xFF, 0xFF, 0xFF)
GREY          = RGBColor(0x88, 0x9A, 0xB0)
RED           = RGBColor(0xFF, 0x17, 0x44)
ORANGE        = RGBColor(0xFF, 0x91, 0x00)
GREEN         = RGBColor(0x4C, 0xAF, 0x50)
PURPLE        = RGBColor(0x9C, 0x27, 0xB0)

W = Inches(13.33)
H = Inches(7.5)

prs = Presentation()
prs.slide_width  = W
prs.slide_height = H

BLANK = prs.slide_layouts[6]   # completely blank layout

# ── Helpers ────────────────────────────────────────────────────────────────────

def add_slide():
    slide = prs.slides.add_slide(BLANK)
    # Dark background rectangle
    bg = slide.shapes.add_shape(1, 0, 0, W, H)
    bg.fill.solid();  bg.fill.fore_color.rgb = BG_DARK
    bg.line.fill.background()
    return slide

def txt(slide, text, x, y, w, h,
        size=18, bold=False, color=WHITE,
        align=PP_ALIGN.LEFT, wrap=True):
    tf = slide.shapes.add_textbox(x, y, w, h).text_frame
    tf.word_wrap = wrap
    p = tf.paragraphs[0]
    p.alignment = align
    run = p.add_run()
    run.text = text
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    return tf

def card(slide, x, y, w, h, color=BG_CARD, border=CYAN):
    sh = slide.shapes.add_shape(1, x, y, w, h)
    sh.fill.solid(); sh.fill.fore_color.rgb = color
    sh.line.color.rgb = border; sh.line.width = Pt(1)
    return sh

def bar(slide, x, y, w, h, color=CYAN):
    sh = slide.shapes.add_shape(1, x, y, w, h)
    sh.fill.solid(); sh.fill.fore_color.rgb = color
    sh.line.fill.background()

def accent_line(slide, y=Inches(1.05)):
    bar(slide, Inches(0.5), y, Inches(12.33), Pt(2), CYAN)

def slide_header(slide, title, subtitle=""):
    bar(slide, 0, 0, W, Inches(1))
    bar(slide, 0, 0, Inches(0.08), Inches(1), CYAN)
    txt(slide, title, Inches(0.25), Inches(0.1), Inches(12), Inches(0.55),
        size=28, bold=True, color=CYAN)
    if subtitle:
        txt(slide, subtitle, Inches(0.25), Inches(0.6), Inches(12), Inches(0.35),
            size=13, color=GREY)

def bullet_card(slide, x, y, w, h, title, bullets, title_color=CYAN, bullet_size=16):
    card(slide, x, y, w, h)
    txt(slide, title, x+Inches(0.15), y+Inches(0.1), w-Inches(0.3), Inches(0.38),
        size=14, bold=True, color=title_color)
    bar(slide, x+Inches(0.15), y+Inches(0.45), w-Inches(0.3), Pt(1), title_color)
    btext = "\n".join(f"  • {b}" for b in bullets)
    txt(slide, btext, x+Inches(0.15), y+Inches(0.52), w-Inches(0.3), h-Inches(0.65),
        size=bullet_size, color=WHITE)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 1 — TITLE
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()

# gradient feel via stacked bars
for i in range(20):
    c = RGBColor(0x0A, 0x0E+i, 0x1A+i*3)
    bar(sl, 0, Inches(i*0.375), W, Inches(0.38), c)

# big glow circle
circ = sl.shapes.add_shape(9, Inches(9.5), Inches(1.5), Inches(5), Inches(5))
circ.fill.solid(); circ.fill.fore_color.rgb = RGBColor(0x00,0x30,0x40)
circ.line.color.rgb = CYAN; circ.line.width = Pt(1.5)

txt(sl, "NETCORE", Inches(0.8), Inches(1.5), Inches(8), Inches(1.8),
    size=72, bold=True, color=CYAN, align=PP_ALIGN.LEFT)
txt(sl, "An Intelligent Cognitive Framework for", Inches(0.8), Inches(3.2), Inches(8.5), Inches(0.6),
    size=22, color=WHITE)
txt(sl, "Real-Time Network Threat Detection", Inches(0.8), Inches(3.75), Inches(8.5), Inches(0.6),
    size=22, color=WHITE)
txt(sl, "and Automated Response", Inches(0.8), Inches(4.3), Inches(8.5), Inches(0.6),
    size=22, color=WHITE)
bar(sl, Inches(0.8), Inches(5.0), Inches(5), Pt(2), CYAN)
txt(sl, "v3.0.0  |  Zero-Trust · AI/ML · Real-Time · Compliance", Inches(0.8), Inches(5.1),
    Inches(9), Inches(0.5), size=13, color=GREY)

# tech tags
for i, (tag, col) in enumerate([("Zero-Trust",CYAN),("LSTM/CNN",PURPLE),("GAN Zero-Day",RED),
                                  ("Kafka",ORANGE),("MITRE ATT&CK",GREEN)]):
    cx = Inches(0.8 + i*2.1)
    card(sl, cx, Inches(5.8), Inches(1.9), Inches(0.5), BG_CARD, col)
    txt(sl, tag, cx+Inches(0.1), Inches(5.85), Inches(1.7), Inches(0.4),
        size=12, bold=True, color=col, align=PP_ALIGN.CENTER)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 2 — WHAT IS NETCORE?
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "What is NETCORE?", "An Intelligent Cognitive Framework for Real-Time Threat Detection")
accent_line(sl)

txt(sl, "NETCORE is a real-time AI-powered cybersecurity platform that continuously monitors, "
        "analyses and responds to network threats using a layered cognitive pipeline.",
    Inches(0.5), Inches(1.2), Inches(12.3), Inches(0.7), size=15, color=GREY)

steps = [
    ("1", "CAPTURE", "Sniffs every live packet from the network interface using Scapy", CYAN),
    ("2", "PROCESS", "Groups packets into flows and extracts 12 statistical ML features", ORANGE),
    ("3", "DETECT",  "Runs Ensemble ML + LSTM/CNN + GAN to classify threat level",       RED),
    ("4", "ENRICH",  "Geo-maps IPs, queries VirusTotal, maps to MITRE ATT&CK technique", PURPLE),
    ("5", "RESPOND", "Auto-blocks IPs, sends email/SIEM alerts, quarantines devices",     GREEN),
]
for i,(num,title,desc,col) in enumerate(steps):
    cx = Inches(0.35 + i*2.57)
    card(sl, cx, Inches(2.0), Inches(2.4), Inches(3.5), BG_CARD, col)
    circ2 = sl.shapes.add_shape(9, cx+Inches(0.85), Inches(2.15), Inches(0.65), Inches(0.65))
    circ2.fill.solid(); circ2.fill.fore_color.rgb = col
    circ2.line.fill.background()
    txt(sl, num, cx+Inches(0.85), Inches(2.15), Inches(0.65), Inches(0.65),
        size=20, bold=True, color=BG_DARK, align=PP_ALIGN.CENTER)
    txt(sl, title, cx+Inches(0.1), Inches(2.9), Inches(2.2), Inches(0.4),
        size=14, bold=True, color=col, align=PP_ALIGN.CENTER)
    txt(sl, desc, cx+Inches(0.1), Inches(3.35), Inches(2.2), Inches(1.8),
        size=12, color=WHITE, align=PP_ALIGN.CENTER)
    if i < 4:
        txt(sl, "→", cx+Inches(2.4), Inches(2.8), Inches(0.3), Inches(0.5),
            size=22, bold=True, color=CYAN)

txt(sl, "Think of NETCORE as a bank's fraud detection system — but for computer networks.",
    Inches(0.5), Inches(5.7), Inches(12.3), Inches(0.5), size=14,
    color=GREY, align=PP_ALIGN.CENTER)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 3 — SYSTEM ARCHITECTURE
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "NETCORE System Architecture", "End-to-end cognitive pipeline")
accent_line(sl)

arch_items = [
    ("🌐 Network Interface", "WiFi / Ethernet packets",  Inches(0.3),  Inches(1.2), CYAN),
    ("📦 Packet Capture",    "Scapy — sniff & parse",    Inches(0.3),  Inches(2.15), CYAN),
    ("⚡ Kafka Topics",       "raw-packets / flow-features / alerts", Inches(3.9), Inches(1.65), ORANGE),
    ("🤖 ML Detection",       "Ensemble RF+XGB+IForest", Inches(7.5),  Inches(1.2), RED),
    ("🧠 Deep Learning",      "LSTM + CNN sequences",    Inches(7.5),  Inches(2.15), PURPLE),
    ("👾 GAN Zero-Day",       "Novel attack detection",  Inches(7.5),  Inches(3.1), RED),
    ("💾 Redis Memory",       "Alerts, flows, trust scores", Inches(3.9), Inches(3.1), GREEN),
    ("🌍 Geo / MITRE",        "Geo-map + ATT&CK mapping",Inches(0.3),  Inches(4.1), PURPLE),
    ("🔒 Zero-Trust",         "Trust scorer + DLP",      Inches(3.9),  Inches(4.1), ORANGE),
    ("📡 FastAPI",            "REST + WebSocket :8000",  Inches(7.5),  Inches(4.1), CYAN),
    ("📊 Dashboard",          "React UI on :3000",       Inches(10.5), Inches(4.1), GREEN),
]
for label, sub, x, y, col in arch_items:
    card(sl, x, y, Inches(3.2), Inches(0.75), BG_CARD, col)
    txt(sl, label, x+Inches(0.1), y+Inches(0.05), Inches(3.0), Inches(0.38),
        size=13, bold=True, color=col)
    txt(sl, sub, x+Inches(0.1), y+Inches(0.4), Inches(3.0), Inches(0.3),
        size=11, color=GREY)

# arrows
for ax, ay, label in [
    (Inches(1.7), Inches(1.95), "↓"), (Inches(3.5), Inches(2.0), "→"),
    (Inches(3.5), Inches(2.9), "→"),  (Inches(3.5), Inches(3.7), "→"),
    (Inches(7.2), Inches(1.45), "→"), (Inches(7.2), Inches(2.4), "→"),
    (Inches(10.2), Inches(4.35), "→"),
]:
    txt(sl, label, ax, ay, Inches(0.4), Inches(0.4), size=18, bold=True, color=CYAN)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 4 — PACKET CAPTURE & FEATURE EXTRACTION
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "Packet Capture & Feature Extraction",
             "app/packet_capture.py  |  app/feature_extractor.py")
accent_line(sl)

bullet_card(sl, Inches(0.3), Inches(1.2), Inches(5.8), Inches(3.6),
    "📦 Packet Capture (Scapy)",
    ["Sniffs every packet on the NIC in real-time",
     "Extracts: src/dst IP, port, protocol, TCP flags",
     "Groups packets → FLOWS (same IP+port pair)",
     "TLS handshakes parsed on port 443",
     "Publishes flows to Kafka: raw-packets topic",
     "Runs as background thread — non-blocking"])

features = [
    ("flow_duration","How long the session lasted"),
    ("packet_count", "Number of packets in flow"),
    ("byte_count",   "Total bytes transferred"),
    ("bytes_per_sec","Data rate / bandwidth"),
    ("avg_iat",      "Avg inter-arrival time gap"),
    ("std_iat",      "Variation in arrival gaps"),
    ("avg_pkt_size", "Average packet size"),
    ("std_pkt_size", "Variance in packet sizes"),
]
card(sl, Inches(6.4), Inches(1.2), Inches(6.6), Inches(5.5), BG_CARD, ORANGE)
txt(sl, "📐 12 ML Features Extracted Per Flow", Inches(6.6), Inches(1.3),
    Inches(6.2), Inches(0.4), size=14, bold=True, color=ORANGE)
bar(sl, Inches(6.6), Inches(1.72), Inches(6.0), Pt(1), ORANGE)
for i, (f, d) in enumerate(features):
    ry = Inches(1.85 + i*0.48)
    bar(sl, Inches(6.6), ry, Inches(0.05), Inches(0.35), CYAN)
    txt(sl, f, Inches(6.75), ry, Inches(2.3), Inches(0.38), size=12, bold=True, color=CYAN)
    txt(sl, d, Inches(9.1),  ry, Inches(3.7), Inches(0.38), size=12, color=WHITE)

txt(sl, "💡 DDoS pattern: high packets_per_sec + very low avg_iat + tiny avg_pkt_size",
    Inches(0.3), Inches(5.0), Inches(13.0), Inches(0.4),
    size=13, color=ORANGE, align=PP_ALIGN.CENTER)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 5 — ML DETECTION ENGINE
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "ML Detection Engine — Ensemble + Deep Learning",
             "app/detector.py  |  app/deep_detector.py")
accent_line(sl)

models = [
    ("🌲 Random Forest",    "Supervised — many decision trees vote\n'if pkt_count>500 & avg_iat<0.01 → DDoS'", CYAN,   Inches(0.3)),
    ("⚡ XGBoost",           "Gradient Boosted Trees\nLearns from previous mistakes iteratively", ORANGE, Inches(4.55)),
    ("🔍 Isolation Forest", "Unsupervised — no labels needed\nAnomalies isolated in random trees easily", GREEN,  Inches(8.8)),
]
for label, desc, col, cx in models:
    card(sl, cx, Inches(1.2), Inches(4.0), Inches(2.2), BG_CARD, col)
    txt(sl, label, cx+Inches(0.15), Inches(1.3), Inches(3.7), Inches(0.45),
        size=15, bold=True, color=col)
    txt(sl, desc, cx+Inches(0.15), Inches(1.8), Inches(3.7), Inches(1.5),
        size=13, color=WHITE)

txt(sl, "↘             Majority Vote (2/3)              ↙", Inches(0.3), Inches(3.5),
    Inches(12.7), Inches(0.5), size=16, bold=True, color=CYAN, align=PP_ALIGN.CENTER)

card(sl, Inches(4.2), Inches(4.05), Inches(4.9), Inches(1.2), BG_CARD, CYAN)
txt(sl, "🎯 ENSEMBLE DECISION", Inches(4.35), Inches(4.1), Inches(4.6), Inches(0.45),
    size=14, bold=True, color=CYAN, align=PP_ALIGN.CENTER)
for lvl, col, score in [("🔴 HIGH  — score > 0.8", RED, ""),
                          ("🟡 MEDIUM — score > 0.5", ORANGE, ""),
                          ("🟢 LOW   — score ≤ 0.5", GREEN, "")]:
    pass
txt(sl, "🔴 score > 0.8 → HIGH\n🟡 score > 0.5 → MEDIUM\n🟢 score ≤ 0.5 → LOW",
    Inches(4.35), Inches(4.55), Inches(4.6), Inches(0.65), size=13, color=WHITE)

bullet_card(sl, Inches(0.3), Inches(5.4), Inches(6.1), Inches(1.8),
    "🧠 LSTM / CNN (Deep Learning)",
    ["LSTM — looks at last N flows over time (slow scans)",
     "CNN — detects local patterns in traffic bursts",
     "Catches stealthy attacks the ensemble may miss"])
bullet_card(sl, Inches(6.6), Inches(5.4), Inches(6.4), Inches(1.8),
    "👾 GAN Zero-Day Detector",
    ["Generator creates fake 'normal' traffic",
     "Discriminator learns to spot un-reconstructable flows",
     "96.5% detection rate on never-seen-before attacks"])

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 6 — KAFKA & REDIS
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "Kafka Message Queue  &  Redis Cognitive Memory",
             "Infrastructure — docker-compose.yml  |  app/redis_client.py")
accent_line(sl)

bullet_card(sl, Inches(0.3), Inches(1.2), Inches(6.1), Inches(3.5),
    "⚡ Apache Kafka — The NETCORE Conveyor Belt",
    ["Decouples each stage of the pipeline",
     "raw-packets  →  Feature Extractor Consumer",
     "flow-features →  Detection Consumer",
     "alerts        →  FastAPI Dashboard",
     "Each stage scales independently",
     "Handles bursts without dropping data",
     "Start: docker-compose up -d"])

redis_keys = [
    ("recent_alerts",         "Last 100 security alerts"),
    ("ip_blacklist",          "Set of blocked IP addresses"),
    ("trust_score:{ip}",      "Zero-Trust score (0.0–1.0)"),
    ("dhcp_fingerprint:{ip}", "Device type from DHCP sniffer"),
    ("quarantine_zones",      "Currently isolated devices"),
    ("zero_day_alerts",       "GAN-detected novel attacks"),
    ("audit_blockchain_chain","Tamper-proof audit log"),
    ("critical_assets:all",   "Set of protected servers"),
]
card(sl, Inches(6.6), Inches(1.2), Inches(6.4), Inches(4.8), BG_CARD, GREEN)
txt(sl, "💾 Redis — NETCORE Cognitive Memory", Inches(6.75), Inches(1.3),
    Inches(6.1), Inches(0.4), size=14, bold=True, color=GREEN)
bar(sl, Inches(6.75), Inches(1.72), Inches(6.0), Pt(1), GREEN)
for i, (k, v) in enumerate(redis_keys):
    ry = Inches(1.85 + i*0.52)
    txt(sl, k, Inches(6.75), ry, Inches(3.3), Inches(0.45), size=11, bold=True, color=CYAN)
    txt(sl, v, Inches(10.1), ry, Inches(2.7), Inches(0.45), size=11, color=GREY)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 7 — ZERO-TRUST & DHCP FINGERPRINTING
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "Zero-Trust Architecture & DHCP Device Fingerprinting",
             "app/zero_trust/  |  app/zero_trust/dhcp_fingerprint.py")
accent_line(sl)

txt(sl, "Traditional: Trust everyone inside the network.\n"
        "NETCORE Zero-Trust: Verify every connection every time — trust nobody by default.",
    Inches(0.5), Inches(1.15), Inches(12.3), Inches(0.75), size=14, color=GREY)

factors = [
    ("Device Compliance",  "AV on, patched?",         CYAN),
    ("User Behaviour",     "Normal hours & patterns?", ORANGE),
    ("Location Context",   "Office IP / allowed country?", GREEN),
    ("Time Context",       "9am–5pm weekday?",         PURPLE),
    ("Recent Risk",        "Alert history this hour?", RED),
    ("NETCORE Anomaly",    "ML anomaly score?",        ORANGE),
]
txt(sl, "Trust Score = Device × Behaviour × Location × Time × Risk × (1 − Anomaly)",
    Inches(0.5), Inches(1.95), Inches(12.3), Inches(0.45),
    size=14, bold=True, color=CYAN, align=PP_ALIGN.CENTER)

for i, (f, d, col) in enumerate(factors):
    cx = Inches(0.3 + (i%3)*4.35)
    cy = Inches(2.55 + (i//3)*1.1)
    card(sl, cx, cy, Inches(4.1), Inches(0.95), BG_CARD, col)
    txt(sl, f, cx+Inches(0.15), cy+Inches(0.05), Inches(3.8), Inches(0.38),
        size=13, bold=True, color=col)
    txt(sl, d, cx+Inches(0.15), cy+Inches(0.5), Inches(3.8), Inches(0.38),
        size=12, color=WHITE)

bullet_card(sl, Inches(0.3), Inches(4.85), Inches(12.5), Inches(1.9),
    "📡 DHCP Device Fingerprinting — NEW (Passive Sniffer)",
    ["Passively sniffs DHCP Option 55 (Parameter Request List) — different for every OS",
     "Windows 10: [1,15,3,6,44,46,47,31,33,121,249,43]  |  iPhone: [1,121,3,6,15,119,252,95,44,46]  |  IoT: [1,3,6]",
     "Also uses Option 60 (Vendor Class), Hostname, MAC OUI → identifies: 💻 Laptop / 📱 Phone / 🔌 IoT / 🖥️ Server",
     "Stores result in Redis: dhcp_fingerprint:{ip}  |  TrustScorer uses this to enrich every decision"])

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 8 — THREAT INTEL, SIEM, INCIDENT RESPONSE
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "Threat Intelligence  ·  SIEM  ·  Incident Response",
             "app/threat_intel.py  |  app/siem_integration.py  |  app/incident_response.py")
accent_line(sl)

bullet_card(sl, Inches(0.3), Inches(1.2), Inches(4.1), Inches(5.5),
    "🌐 VirusTotal Threat Intel",
    ["Queries VirusTotal (70+ AV engines) on every suspicious IP",
     "Returns: malicious count, suspicious count,",
     "country, ISP, AS owner",
     "API key stored in .env as VIRUSTOTAL_API_KEY",
     "Result enriches every alert on the dashboard",
     "GeoLite2 DB: IP → Country/City/Lat/Lng",
     "Used for 3D Attack Globe animation"])

bullet_card(sl, Inches(4.65), Inches(1.2), Inches(4.1), Inches(5.5),
    "📤 SIEM — Elasticsearch",
    ["Ships every alert to Elasticsearch",
     "Enables SOC queries like:",
     "  'HIGH alerts from Russia, port 22'",
     "  'All lateral movement last 24h'",
     "Kibana dashboards can viz the data",
     "Toggle via ELASTICSEARCH_ENABLED in .env"])

rows = [
    ("HIGH threat detected",   "Auto-block IP in firewall",          RED),
    ("Alert count > 50",       "Add to blacklist for 24 hours",      ORANGE),
    ("Repeated port scanning", "Rate-limit the source IP",           ORANGE),
    ("Data exfiltration",      "Kill connection + alert SOC by email",RED),
    ("Anomaly score > 0.8",    "Trust score reduced, may Quarantine", PURPLE),
]
card(sl, Inches(9.0), Inches(1.2), Inches(4.0), Inches(5.5), BG_CARD, GREEN)
txt(sl, "⚡ Auto Incident Response", Inches(9.15), Inches(1.3), Inches(3.7),
    Inches(0.4), size=14, bold=True, color=GREEN)
bar(sl, Inches(9.15), Inches(1.72), Inches(3.6), Pt(1), GREEN)
for i, (trig, action, col) in enumerate(rows):
    ry = Inches(1.85 + i*0.95)
    card(sl, Inches(9.15), ry, Inches(3.6), Inches(0.85), RGBColor(0x0D,0x1B,0x2A), col)
    txt(sl, f"🔔 {trig}", Inches(9.25), ry+Inches(0.05), Inches(3.4), Inches(0.35),
        size=11, bold=True, color=col)
    txt(sl, f"→ {action}", Inches(9.25), ry+Inches(0.42), Inches(3.4), Inches(0.35),
        size=11, color=WHITE)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 9 — MITRE ATT&CK, KILL CHAIN, UEBA
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "MITRE ATT&CK  ·  Kill Chain  ·  UEBA Engine",
             "app/phase2/mitre_mapper.py  |  kill_chain.py  |  ueba_engine.py")
accent_line(sl)

bullet_card(sl, Inches(0.3), Inches(1.2), Inches(4.1), Inches(5.5),
    "🎯 MITRE ATT&CK Mapping",
    ["Maps every alert to a MITRE technique ID",
     "T1572 — Protocol Tunneling (DNS)",
     "T1046 — Network Service Discovery",
     "T1041 — Exfiltration over C2 Channel",
     "T1021 — Remote Services (SSH brute)",
     "SOC sees: not just 'anomaly' but exact",
     "adversary technique being used",
     "Shown as heatmap in MITREMatrix.js"])

stages = ["Reconnaissance","Weaponization","Delivery",
          "Exploitation","Installation","C2","Actions"]
card(sl, Inches(4.65), Inches(1.2), Inches(4.1), Inches(5.5), BG_CARD, ORANGE)
txt(sl, "⚔️ Cyber Kill Chain Tracker", Inches(4.8), Inches(1.3), Inches(3.8),
    Inches(0.4), size=14, bold=True, color=ORANGE)
bar(sl, Inches(4.8), Inches(1.72), Inches(3.6), Pt(1), ORANGE)
for i, stage in enumerate(stages):
    ry = Inches(1.85 + i*0.65)
    col = RED if i >= 4 else (ORANGE if i >= 2 else GREEN)
    card(sl, Inches(4.8), ry, Inches(3.6), Inches(0.55), BG_DARK, col)
    txt(sl, f"Stage {i+1}: {stage}", Inches(4.95), ry+Inches(0.1),
        Inches(3.2), Inches(0.38), size=12, bold=(i>=3), color=col)

bullet_card(sl, Inches(9.0), Inches(1.2), Inches(4.0), Inches(5.5),
    "👤 UEBA Engine",
    ["Builds per-user baseline from traffic history",
     "Detects deviations from normal behaviour",
     "Example:",
     "  Normal: 5 servers, 9am–5pm",
     "  Alert:  200 servers, 2am, 10GB",
     "  → Insider Threat / Compromised Acct",
     "Risk score stored: ueba:risk:{ip}",
     "CriticalAssets uses UEBA score > 0.6"])

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 10 — BLOCKCHAIN AUDIT & CRITICAL ASSETS
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "Blockchain Audit Trail  &  Critical Asset Manager",
             "app/compliance/blockchain_audit.py  |  critical_assets.py")
accent_line(sl)

txt(sl, "Why blockchain? Regular logs CAN be deleted. NETCORE's chain = cryptographically linked — tampering is mathematically detectable.",
    Inches(0.5), Inches(1.15), Inches(12.3), Inches(0.55), size=13, color=GREY)

blocks = [
    ("GENESIS\nBlock #0", "'0'×64\nprevious_hash", "a3f7bc91..."),
    ("BATCH\nBlock #1", "a3f7bc91...\nprevious_hash", "d92m44ab..."),
    ("BATCH\nBlock #2", "d92m44ab...\nprevious_hash", "ff01cc77..."),
]
for i, (btype, prev, bhash) in enumerate(blocks):
    cx = Inches(0.3 + i*3.8)
    card(sl, cx, Inches(1.9), Inches(3.5), Inches(2.2), BG_CARD, CYAN)
    txt(sl, btype, cx+Inches(0.15), Inches(2.0), Inches(3.2), Inches(0.6),
        size=13, bold=True, color=CYAN)
    txt(sl, prev, cx+Inches(0.15), Inches(2.6), Inches(3.2), Inches(0.5),
        size=11, color=ORANGE)
    txt(sl, f"SHA256 hash:\n{bhash}", cx+Inches(0.15), Inches(3.1),
        Inches(3.2), Inches(0.6), size=11, color=GREEN)
    if i < 2:
        txt(sl, "→", cx+Inches(3.5), Inches(2.9), Inches(0.4), Inches(0.4),
            size=20, bold=True, color=CYAN)

txt(sl, "New block sealed every 60 seconds OR 100 events.  Events logged: ALERT · BLOCK_EVENT · CONFIG_CHANGE",
    Inches(0.3), Inches(4.2), Inches(11.5), Inches(0.4), size=12, color=GREY)

card(sl, Inches(0.3), Inches(4.7), Inches(12.5), Inches(2.0), BG_CARD, ORANGE)
txt(sl, "🏢 Critical Asset Manager — Auto-Discovery 5 Methods", Inches(0.45), Inches(4.8),
    Inches(12.0), Inches(0.4), size=14, bold=True, color=ORANGE)
methods = [
    "Port scanning from Redis flows\n(DB=3306, Auth=389, Web=443)",
    "Top 10% traffic volume\n→ web_servers",
    "Attack frequency > 10\n→ high_risk_assets",
    "UEBA risk score > 0.6\n→ high_risk_assets",
    "DLP pattern match\n(credit/ssn/phi in alerts)",
]
for i, m in enumerate(methods):
    cx = Inches(0.45 + i*2.51)
    card(sl, cx, Inches(5.3), Inches(2.35), Inches(1.25), BG_DARK, ORANGE)
    txt(sl, f"Method {i+1}", cx+Inches(0.1), Inches(5.35), Inches(2.1),
        Inches(0.3), size=10, bold=True, color=ORANGE)
    txt(sl, m, cx+Inches(0.1), Inches(5.65), Inches(2.1), Inches(0.8),
        size=10, color=WHITE)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 11 — COMPLIANCE
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "Compliance Engine — PCI-DSS · GDPR · HIPAA · ISO 27001",
             "app/compliance/compliance_engine.py")
accent_line(sl)

frameworks = [
    ("💳 PCI-DSS", "Payment Card Industry", "Encrypt traffic, protect cardholder data",
     "database_servers, payment_servers, web_servers", CYAN),
    ("🇪🇺 GDPR",   "EU General Data Protection", "Right to erasure, protect personal data",
     "sensitive_data_servers, auth_servers, databases", GREEN),
    ("🏥 HIPAA",   "US Healthcare", "Protect patient health information (PHI)",
     "sensitive_data_servers, database_servers", ORANGE),
    ("📋 ISO 27001","Information Security Mgmt", "Security controls & risk management",
     "web_servers, databases, auth_servers", PURPLE),
]
for i, (name, org, req, assets, col) in enumerate(frameworks):
    cx = Inches(0.3 + (i%2)*6.5)
    cy = Inches(1.2 + (i//2)*2.85)
    card(sl, cx, cy, Inches(6.2), Inches(2.65), BG_CARD, col)
    txt(sl, name, cx+Inches(0.15), cy+Inches(0.1), Inches(5.9), Inches(0.45),
        size=16, bold=True, color=col)
    txt(sl, org,  cx+Inches(0.15), cy+Inches(0.5), Inches(5.9), Inches(0.35),
        size=12, color=GREY)
    bar(sl, cx+Inches(0.15), cy+Inches(0.85), Inches(5.7), Pt(1), col)
    txt(sl, f"Requires: {req}", cx+Inches(0.15), cy+Inches(0.95), Inches(5.9), Inches(0.6),
        size=12, color=WHITE)
    txt(sl, f"Assets monitored: {assets}", cx+Inches(0.15), cy+Inches(1.7),
        Inches(5.9), Inches(0.6), size=11, color=GREY)

txt(sl, "Each framework returns a 0–100 compliance score + list of violations → shown on NETCORE dashboard",
    Inches(0.3), Inches(7.1), Inches(12.7), Inches(0.35), size=12, color=GREY, align=PP_ALIGN.CENTER)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 12 — DNS SECURITY
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "DNS Security — 4 Attack Types Detected",
             "app/security/dns_security.py")
accent_line(sl)

txt(sl, "DNS = the internet's phone book. Attackers abuse DNS for covert communication because port 53 is rarely blocked.",
    Inches(0.5), Inches(1.15), Inches(12.3), Inches(0.5), size=14, color=GREY)

attacks = [
    ("🕳️ DNS Tunneling\nT1572", RED,
     ["Attackers encode data inside DNS queries",
      "to exfiltrate data past firewalls",
      "Detection: subdomain length > 40 chars",
      "Shannon entropy > 3.5 (high randomness)",
      "Base64 pattern matching in subdomain",
      '"google" entropy=2.58  →  NORMAL',
      '"x7Kq2mN9pLrTs6vW" entropy=4.0 → ⚠️']),
    ("🎲 DGA — Domain Generation\nT1568", ORANGE,
     ["Malware generates random domains daily",
      "to hide C2 server addresses",
      "Detection: consonant ratio > 80%",
      "(real words have vowels!)",
      "Regex pattern for gibberish strings",
      "Example: 'xkqvtrpzmn.com' → ⚠️"]),
    ("🔤 Typosquatting\nT1566", PURPLE,
     ["Fake domains like gooogle.com",
      "designed to trick users",
      "Detection: compares against top-100",
      "legitimate domains with normalization",
      "Edit distance / Levenshtein check",
      "paypa1.com vs paypal.com → ⚠️"]),
    ("⚠️ Suspicious TLDs", CYAN,
     ["Free/cheap TLDs used for attacks",
      ".tk  .xyz  .click  .top  .gq",
      "Any query to these TLDs logged",
      "Cross-referenced with threat intel",
      "High false-positive risk — tunable"]),
]
for i, (title, col, bullets) in enumerate(attacks):
    cx = Inches(0.3 + (i%2)*6.5)
    cy = Inches(1.8 + (i//2)*2.7)
    bullet_card(sl, cx, cy, Inches(6.2), Inches(2.5), title, bullets,
                title_color=col, bullet_size=12)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 13 — REACT DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "NETCORE React Dashboard — 20+ Components",
             "dashboard/src/  |  localhost:3000")
accent_line(sl)

components = [
    ("StatsCards.js",       "KPI: flows, anomalies, blocked IPs",  CYAN),
    ("AlertFeed.js",        "Real-time WebSocket alert stream",     RED),
    ("AttackMap3D.js",      "3D globe with animated attack arcs",   PURPLE),
    ("ThreatChart.js",      "Threat trend line chart over time",    ORANGE),
    ("MITREMatrix.js",      "Interactive ATT&CK heatmap",           RED),
    ("GANZeroDay.js",       "GAN zero-day detection feed",          PURPLE),
    ("DNSDashboard.js",     "DNS threat analysis panel",            CYAN),
    ("UEBADashboard.js",    "User behaviour analytics viz",         GREEN),
    ("Phase1Dashboard.js",  "Zero-Trust + DLP status",             ORANGE),
    ("CompliancePanel.js",  "PCI/GDPR/HIPAA/ISO scores",           GREEN),
    ("BlockedIPs.js",       "Blacklisted IPs + unblock button",     RED),
    ("ThreatIntelIPs.js",   "VirusTotal scan results table",        CYAN),
    ("SystemArchitecture.js","Animated NETCORE pipeline diagram",   PURPLE),
    ("ReportButton.js",     "Download PDF/CSV SOC daily report",    ORANGE),
    ("TopIPs.js",           "Most-alerting IPs bar chart",          GREEN),
]
for i, (comp, desc, col) in enumerate(components):
    cx = Inches(0.3 + (i%3)*4.35)
    cy = Inches(1.2 + (i//3)*1.3)
    card(sl, cx, cy, Inches(4.1), Inches(1.15), BG_CARD, col)
    txt(sl, comp, cx+Inches(0.12), cy+Inches(0.08), Inches(3.85), Inches(0.38),
        size=12, bold=True, color=col)
    txt(sl, desc, cx+Inches(0.12), cy+Inches(0.52), Inches(3.85), Inches(0.55),
        size=11, color=WHITE)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 14 — COMPLETE DATA FLOW
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "NETCORE — Complete Data Flow",
             "End-to-end journey of a single attack packet")
accent_line(sl)

steps10 = [
    ("1. Packet Arrives",         "TCP from 185.45.12.99:4444 → server:22",                  CYAN),
    ("2. Scapy Captures",         "packet_capture.py appends to flow buffer",                 CYAN),
    ("3. Kafka: raw-packets",     "Flow published to Kafka topic",                            ORANGE),
    ("4. Feature Extraction",     "12 features computed, sent to flow-features topic",        ORANGE),
    ("5. Ensemble ML",            "RF+XGB+IForest vote → score: 0.94 → HIGH",                RED),
    ("6. LSTM / GAN",             "LSTM confirms temporal pattern. GAN: novel attack.",        RED),
    ("7. Enrichment",             "Romania · VirusTotal 35/70 · T1021 SSH brute · Stage 2",  PURPLE),
    ("8. Incident Response",      "Auto-block firewall · Email SOC · Ship to Elasticsearch",  GREEN),
    ("9. Redis + Blockchain",     "Alert stored · Blockchain block sealed with hash",         GREEN),
    ("10. Dashboard Push",        "WebSocket → Red card · 3D arc · MITRE heatmap update",    CYAN),
]
for i, (step, detail, col) in enumerate(steps10):
    cx = Inches(0.3 + (i%2)*6.5)
    cy = Inches(1.2 + (i//2)*1.2)
    bar(sl, cx, cy+Inches(0.15), Inches(0.04), Inches(0.65), col)
    txt(sl, step, cx+Inches(0.15), cy+Inches(0.05), Inches(2.8), Inches(0.38),
        size=13, bold=True, color=col)
    txt(sl, detail, cx+Inches(0.15), cy+Inches(0.45), Inches(6.15), Inches(0.6),
        size=12, color=WHITE)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 15 — HOW TO RUN + GLOSSARY
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
slide_header(sl, "How to Run NETCORE  ·  Key Glossary",
             "Quick-start guide and terminology reference")
accent_line(sl)

bullet_card(sl, Inches(0.3), Inches(1.2), Inches(5.8), Inches(4.5),
    "🚀 Starting NETCORE",
    ["Step 1 — Start Infrastructure:",
     "  docker-compose up -d",
     "  (starts Kafka + Zookeeper + Redis)",
     "",
     "Step 2 — Start Backend API:",
     "  python -m uvicorn app.main:app",
     "  --reload --port 8000",
     "",
     "Step 3 — Start Dashboard:",
     "  cd dashboard && npm start",
     "",
     "Step 4 — Simulate Traffic:",
     "  python generate_fake_traffic.py",
     "",
     "Dashboard → http://localhost:3000",
     "API Docs  → http://localhost:8000/docs"])

glossary = [
    ("NETCORE",         "This AI cognitive threat detection framework"),
    ("Flow",            "Grouped packets with same src/dst within time window"),
    ("Ensemble",        "3 ML models voting together for accuracy"),
    ("Zero-Day",        "Attack never seen before — caught by GAN"),
    ("GAN",             "Two neural nets competing → zero-day detector"),
    ("LSTM",            "RNN for sequences — catches slow/stealthy attacks"),
    ("Zero-Trust",      "Verify every connection, trust nobody by default"),
    ("MITRE ATT&CK",    "Encyclopedia of adversary techniques (T-IDs)"),
    ("Kill Chain",      "7 stages of a cyberattack from recon to exfil"),
    ("UEBA",            "User behaviour baseline + anomaly detection"),
    ("IOC",             "Indicator of Compromise — evidence of attack"),
    ("Shannon Entropy",  "Measure of randomness (used in DNS detection)"),
]
card(sl, Inches(6.4), Inches(1.2), Inches(6.6), Inches(5.5), BG_CARD, CYAN)
txt(sl, "💡 Key Terminology", Inches(6.6), Inches(1.3), Inches(6.2), Inches(0.4),
    size=14, bold=True, color=CYAN)
bar(sl, Inches(6.6), Inches(1.72), Inches(6.0), Pt(1), CYAN)
for i, (term, defn) in enumerate(glossary):
    ry = Inches(1.85 + i*0.38)
    txt(sl, term, Inches(6.65), ry, Inches(1.8), Inches(0.35), size=11, bold=True, color=CYAN)
    txt(sl, defn, Inches(8.55), ry, Inches(4.3), Inches(0.35), size=11, color=WHITE)

# ══════════════════════════════════════════════════════════════════════════════
# SLIDE 16 — THANK YOU
# ══════════════════════════════════════════════════════════════════════════════
sl = add_slide()
for i in range(20):
    c = RGBColor(0x0A, 0x0E+i, 0x1A+i*3)
    bar(sl, 0, Inches(i*0.375), W, Inches(0.38), c)

circ3 = sl.shapes.add_shape(9, Inches(4.7), Inches(1.2), Inches(3.9), Inches(3.9))
circ3.fill.solid(); circ3.fill.fore_color.rgb = RGBColor(0x00,0x20,0x30)
circ3.line.color.rgb = CYAN; circ3.line.width = Pt(2)

txt(sl, "NETCORE", Inches(1), Inches(1.6), Inches(11.3), Inches(1.8),
    size=60, bold=True, color=CYAN, align=PP_ALIGN.CENTER)
txt(sl, "An Intelligent Cognitive Framework", Inches(1), Inches(3.3), Inches(11.3), Inches(0.6),
    size=20, color=WHITE, align=PP_ALIGN.CENTER)
txt(sl, "for Real-Time Network Threat Detection and Automated Response",
    Inches(1), Inches(3.85), Inches(11.3), Inches(0.55),
    size=18, color=WHITE, align=PP_ALIGN.CENTER)
bar(sl, Inches(4), Inches(4.55), Inches(5.3), Pt(2), CYAN)

for i, (tag, col) in enumerate([("v3.0.0", CYAN),("Zero-Trust AI", PURPLE),
                                   ("Patent-Ready",GREEN),("96.5% Zero-Day",RED)]):
    cx = Inches(1.5 + i*2.55)
    card(sl, cx, Inches(4.8), Inches(2.3), Inches(0.5), BG_CARD, col)
    txt(sl, tag, cx+Inches(0.1), Inches(4.85), Inches(2.1), Inches(0.4),
        size=12, bold=True, color=col, align=PP_ALIGN.CENTER)

txt(sl, "Backend: FastAPI + Python 3.10  ·  ML: Scikit-learn + TensorFlow  ·  Frontend: React + MUI + Three.js",
    Inches(0.5), Inches(5.6), Inches(12.3), Inches(0.4),
    size=12, color=GREY, align=PP_ALIGN.CENTER)
txt(sl, "Infrastructure: Kafka + Redis + Docker  ·  Compliance: PCI-DSS · GDPR · HIPAA · ISO27001",
    Inches(0.5), Inches(6.0), Inches(12.3), Inches(0.4),
    size=12, color=GREY, align=PP_ALIGN.CENTER)

# ── Save ───────────────────────────────────────────────────────────────────────
OUT = "NETCORE_Presentation.pptx"
prs.save(OUT)
print(f"✅  Saved: {OUT}  ({len(prs.slides)} slides)")
