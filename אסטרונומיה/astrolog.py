#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║            AstroLog 🔭 — by rainbowcamel                ║
║     יומן מקצועי לצלמי אסטרונומיה                        ║
║  תיעוד · מיקומים · שמיים · ציוד · עיבוד · סטטיסטיקות   ║
╚══════════════════════════════════════════════════════════╝

Requirements:
    pip install rich requests

Usage:
    python3 astrolog.py
"""

import sqlite3, json, math, os, sys
from pathlib import Path
from datetime import datetime, date
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.rule import Rule
from rich.columns import Columns
from rich import box

console = Console()
DB = Path("astrolog.db")

# ──────────────────────────────────────────
#  HELPERS
# ──────────────────────────────────────────
def ok(m):   console.print(f"[bold green]✓[/bold green] {m}")
def err(m):  console.print(f"[bold red]✗[/bold red] {m}")
def info(m): console.print(f"[bold cyan]→[/bold cyan] {m}")
def warn(m): console.print(f"[bold yellow]⚠[/bold yellow] {m}")

# ──────────────────────────────────────────
#  DATABASE
# ──────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB)
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS sessions (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        date        TEXT NOT NULL,
        location    TEXT,
        latitude    REAL,
        longitude   REAL,
        altitude_m  INTEGER DEFAULT 0,
        bortle      INTEGER DEFAULT 5,
        seeing      INTEGER DEFAULT 3,
        transparency INTEGER DEFAULT 3,
        temperature REAL,
        humidity    INTEGER,
        wind_kmh    INTEGER DEFAULT 0,
        moon_phase  TEXT DEFAULT 'Unknown',
        notes       TEXT,
        created_at  TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS targets (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id  INTEGER NOT NULL,
        object_name TEXT NOT NULL,
        object_type TEXT DEFAULT 'Unknown',
        ra          TEXT,
        dec         TEXT,
        constellation TEXT,
        telescope   TEXT,
        camera      TEXT,
        focal_length INTEGER,
        aperture    REAL,
        iso         INTEGER,
        exposure_s  REAL,
        frame_count INTEGER DEFAULT 1,
        filter_used TEXT DEFAULT 'None',
        stacking_method TEXT,
        processing_sw TEXT,
        total_time_min REAL,
        result      TEXT DEFAULT 'pending',
        rating      INTEGER DEFAULT 0,
        fits_path   TEXT,
        notes       TEXT,
        FOREIGN KEY(session_id) REFERENCES sessions(id)
    );
    CREATE TABLE IF NOT EXISTS equipment (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT NOT NULL UNIQUE,
        type        TEXT NOT NULL,
        brand       TEXT,
        model       TEXT,
        specs       TEXT,
        notes       TEXT,
        active      INTEGER DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS locations (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT NOT NULL UNIQUE,
        latitude    REAL,
        longitude   REAL,
        altitude_m  INTEGER DEFAULT 0,
        bortle_avg  INTEGER DEFAULT 5,
        notes       TEXT
    );
    CREATE TABLE IF NOT EXISTS wishlist (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        object_name TEXT NOT NULL,
        object_type TEXT,
        priority    INTEGER DEFAULT 3,
        best_month  TEXT,
        notes       TEXT,
        done        INTEGER DEFAULT 0
    );
    """)
    conn.commit()
    conn.close()

def get_db():
    return sqlite3.connect(DB)

# ──────────────────────────────────────────
#  SKY CONDITIONS HELPERS
# ──────────────────────────────────────────
BORTLE_DESC = {
    1: "שמיים שחורים מושלמים — שביל החלב זורח",
    2: "שמיים שחורים אמיתיים",
    3: "שמיים כפריים/פרברים",
    4: "שמיים כפריים-עירוניים",
    5: "שמיים פרבריים",
    6: "שמיים עירוניים-פרבריים",
    7: "שמיים עירוניים",
    8: "שמיים עירוניים מאוד",
    9: "שמיים של מרכז עיר",
}

SEEING_DESC = {
    1: "נורא", 2: "גרוע", 3: "בינוני",
    4: "טוב",  5: "מצוין"
}

def moon_phase_emoji(phase: str) -> str:
    phases = {
        "new": "🌑", "waxing crescent": "🌒", "first quarter": "🌓",
        "waxing gibbous": "🌔", "full": "🌕", "waning gibbous": "🌖",
        "last quarter": "🌗", "waning crescent": "🌘",
    }
    return phases.get(phase.lower(), "🌙")

def calc_moon_phase() -> str:
    """חישוב פאזת הירח הנוכחית."""
    now = datetime.now()
    diff = now - datetime(2001, 1, 1)
    days = diff.days + diff.seconds / 86400
    lunations = days / 29.53058867
    phase_idx = lunations % 1
    phases = ["new","waxing crescent","first quarter","waxing gibbous",
              "full","waning gibbous","last quarter","waning crescent"]
    return phases[int(phase_idx * 8) % 8]

def calc_total_integration(exposure: float, frames: int) -> float:
    return round(exposure * frames / 60, 2)

OBJECT_TYPES = [
    "Galaxy","Nebula","Star Cluster","Double Star","Planet",
    "Comet","Asteroid","Moon","Star","Other"
]

RESULTS = ["excellent","good","fair","poor","failed","pending"]

# ──────────────────────────────────────────
#  SESSION MANAGEMENT
# ──────────────────────────────────────────
def add_session():
    console.print(Rule("[bold cyan]🌙 סשן צילום חדש[/bold cyan]", style="cyan"))

    date_str  = Prompt.ask("תאריך", default=date.today().isoformat())
    location  = Prompt.ask("מיקום")

    # Quick location lookup
    conn = get_db()
    saved_loc = conn.execute(
        "SELECT * FROM locations WHERE name LIKE ?", (f"%{location}%",)
    ).fetchone()
    conn.close()

    lat = lon = alt = bortle = 0
    if saved_loc:
        info(f"נמצא מיקום שמור: {saved_loc[1]}")
        lat, lon, alt = saved_loc[2], saved_loc[3], saved_loc[4]
        bortle = saved_loc[5]
    else:
        lat      = float(Prompt.ask("קו רוחב (latitude)", default="31.7"))
        lon      = float(Prompt.ask("קו אורך (longitude)", default="35.2"))
        alt      = int(Prompt.ask("גובה מפני הים (מ')", default="0"))
        bortle   = int(Prompt.ask("Bortle scale (1-9)", default="5"))

    seeing  = int(Prompt.ask("Seeing (1-5)", default="3"))
    transp  = int(Prompt.ask("שקיפות (1-5)", default="3"))
    temp    = float(Prompt.ask("טמפרטורה (°C)", default="20"))
    humidity= int(Prompt.ask("לחות (%)", default="50"))
    wind    = int(Prompt.ask("רוח (קמ\"ש)", default="0"))

    moon = calc_moon_phase()
    info(f"פאזת ירח מחושבת: {moon_phase_emoji(moon)} {moon}")
    moon_override = Prompt.ask("פאזת ירח (Enter לאישור)", default=moon)

    notes = Prompt.ask("הערות", default="")

    conn = get_db()
    cur = conn.execute("""
        INSERT INTO sessions (date,location,latitude,longitude,altitude_m,
        bortle,seeing,transparency,temperature,humidity,wind_kmh,moon_phase,notes)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (date_str, location, lat, lon, alt, bortle, seeing, transp,
          temp, humidity, wind, moon_override, notes))
    session_id = cur.lastrowid
    conn.commit()
    conn.close()

    ok(f"סשן #{session_id} נוצר! ({location}, {date_str})")
    return session_id


def list_sessions(limit=20):
    conn = get_db()
    rows = conn.execute("""
        SELECT s.id, s.date, s.location, s.bortle, s.seeing, s.moon_phase,
               COUNT(t.id) as targets,
               SUM(t.total_time_min) as total_min
        FROM sessions s LEFT JOIN targets t ON t.session_id=s.id
        GROUP BY s.id ORDER BY s.date DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()

    if not rows:
        warn("אין סשנים עדיין"); return

    t = Table(title="[bold]🌙 סשני צילום[/bold]", box=box.ROUNDED,
              border_style="cyan", header_style="bold cyan")
    t.add_column("ID",      width=5)
    t.add_column("תאריך",  style="cyan", width=12)
    t.add_column("מיקום",  style="white", width=20)
    t.add_column("Bortle", width=8)
    t.add_column("Seeing", width=8)
    t.add_column("ירח",    width=6)
    t.add_column("יעדים",  width=8)
    t.add_column("זמן כולל", style="green", width=12)

    for r in rows:
        moon_e = moon_phase_emoji(r[5] or "")
        total  = f"{r[7]:.0f} דק'" if r[7] else "—"
        t.add_row(str(r[0]), r[1], r[2], str(r[3]),
                  f"{'★'*r[4]}{'☆'*(5-r[4])}", moon_e,
                  str(r[6]), total)
    console.print(t)


# ──────────────────────────────────────────
#  TARGET (OBJECT) MANAGEMENT
# ──────────────────────────────────────────
def add_target(session_id: int = None):
    console.print(Rule("[bold purple]🔭 יעד צילום חדש[/bold purple]", style="purple"))

    if session_id is None:
        list_sessions(10)
        session_id = int(Prompt.ask("ID סשן"))

    obj_name = Prompt.ask("שם האובייקט (לדוגמה: M42, NGC 7293)")

    # Auto-fill known objects
    known = _lookup_object(obj_name)
    if known:
        info(f"זוהה: {known['name']} — {known['type']} ({known.get('constellation','')})")

    obj_type    = Prompt.ask("סוג", choices=OBJECT_TYPES, default=known.get("type","Nebula") if known else "Nebula")
    ra          = Prompt.ask("RA (לדוגמה: 05h35m)", default=known.get("ra","") if known else "")
    dec         = Prompt.ask("Dec (לדוגמה: -05°23')", default=known.get("dec","") if known else "")
    constellation = Prompt.ask("קבוצת כוכבים", default=known.get("constellation","") if known else "")

    # Equipment
    telescope   = Prompt.ask("טלסקופ/עדשה")
    camera      = Prompt.ask("מצלמה")
    focal       = int(Prompt.ask("אורך מוקד (מ\"מ)", default="500"))
    aperture    = float(Prompt.ask("פתחה (f/)", default="6"))
    iso         = int(Prompt.ask("ISO", default="1600"))
    exposure    = float(Prompt.ask("חשיפה (שניות)", default="120"))
    frames      = int(Prompt.ask("מספר פריימים", default="60"))
    filter_used = Prompt.ask("פילטר", default="None")

    total_time  = calc_total_integration(exposure, frames)
    info(f"זמן אינטגרציה כולל: [bold green]{total_time} דקות[/bold green]")

    stacking    = Prompt.ask("תוכנת Stacking", default="DeepSkyStacker")
    proc_sw     = Prompt.ask("תוכנת עיבוד", default="PixInsight")
    result      = Prompt.ask("תוצאה", choices=RESULTS, default="pending")
    rating      = int(Prompt.ask("דירוג (0-5)", default="0"))
    fits_path   = Prompt.ask("נתיב FITS (אופציונלי)", default="")
    notes       = Prompt.ask("הערות", default="")

    conn = get_db()
    conn.execute("""
        INSERT INTO targets (session_id,object_name,object_type,ra,dec,constellation,
        telescope,camera,focal_length,aperture,iso,exposure_s,frame_count,filter_used,
        stacking_method,processing_sw,total_time_min,result,rating,fits_path,notes)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (session_id, obj_name, obj_type, ra, dec, constellation,
          telescope, camera, focal, aperture, iso, exposure, frames, filter_used,
          stacking, proc_sw, total_time, result, rating, fits_path, notes))
    conn.commit()
    conn.close()

    ok(f"'{obj_name}' נוסף — {total_time} דקות אינטגרציה")


def list_targets(session_id: int = None):
    conn = get_db()
    if session_id:
        rows = conn.execute("""
            SELECT t.id, t.object_name, t.object_type, t.exposure_s, t.frame_count,
                   t.total_time_min, t.filter_used, t.result, t.rating, s.date
            FROM targets t JOIN sessions s ON s.id=t.session_id
            WHERE t.session_id=?
        """, (session_id,)).fetchall()
    else:
        rows = conn.execute("""
            SELECT t.id, t.object_name, t.object_type, t.exposure_s, t.frame_count,
                   t.total_time_min, t.filter_used, t.result, t.rating, s.date
            FROM targets t JOIN sessions s ON s.id=t.session_id
            ORDER BY s.date DESC LIMIT 30
        """).fetchall()
    conn.close()

    if not rows: warn("אין יעדים"); return

    t = Table(title="[bold]🔭 יעדי צילום[/bold]", box=box.ROUNDED,
              border_style="purple", header_style="bold purple")
    t.add_column("ID",    width=5)
    t.add_column("אובייקט", style="cyan",  width=16)
    t.add_column("סוג",    style="white",  width=14)
    t.add_column("חשיפה",  width=10)
    t.add_column("פריימים",width=9)
    t.add_column("סה\"כ",  style="green",  width=10)
    t.add_column("פילטר",  width=8)
    t.add_column("תוצאה",  width=10)
    t.add_column("דירוג",  width=8)
    t.add_column("תאריך",  style="dim",    width=11)

    RESULT_COLORS = {"excellent":"green","good":"cyan","fair":"yellow",
                     "poor":"red","failed":"red dim","pending":"dim"}

    for r in rows:
        rating_str = "★" * r[8] + "☆" * (5 - r[8])
        res_color  = RESULT_COLORS.get(r[7], "white")
        t.add_row(str(r[0]), r[1], r[2], f"{r[3]}s",
                  str(r[4]), f"{r[5]:.0f}m",
                  r[6], f"[{res_color}]{r[7]}[/{res_color}]",
                  rating_str, r[9])
    console.print(t)


# ──────────────────────────────────────────
#  OBJECT DATABASE (built-in)
# ──────────────────────────────────────────
OBJECT_DB = {
    "M1":  {"name":"Crab Nebula",        "type":"Nebula",       "ra":"05h34m","dec":"+22°01'","constellation":"Taurus"},
    "M8":  {"name":"Lagoon Nebula",      "type":"Nebula",       "ra":"18h03m","dec":"-24°23'","constellation":"Sagittarius"},
    "M13": {"name":"Hercules Cluster",   "type":"Star Cluster", "ra":"16h41m","dec":"+36°28'","constellation":"Hercules"},
    "M16": {"name":"Eagle Nebula",       "type":"Nebula",       "ra":"18h18m","dec":"-13°49'","constellation":"Serpens"},
    "M20": {"name":"Trifid Nebula",      "type":"Nebula",       "ra":"18h02m","dec":"-23°02'","constellation":"Sagittarius"},
    "M27": {"name":"Dumbbell Nebula",    "type":"Nebula",       "ra":"19h59m","dec":"+22°43'","constellation":"Vulpecula"},
    "M31": {"name":"Andromeda Galaxy",   "type":"Galaxy",       "ra":"00h42m","dec":"+41°16'","constellation":"Andromeda"},
    "M33": {"name":"Triangulum Galaxy",  "type":"Galaxy",       "ra":"01h33m","dec":"+30°39'","constellation":"Triangulum"},
    "M42": {"name":"Orion Nebula",       "type":"Nebula",       "ra":"05h35m","dec":"-05°23'","constellation":"Orion"},
    "M45": {"name":"Pleiades",           "type":"Star Cluster", "ra":"03h47m","dec":"+24°07'","constellation":"Taurus"},
    "M51": {"name":"Whirlpool Galaxy",   "type":"Galaxy",       "ra":"13h29m","dec":"+47°12'","constellation":"Canes Venatici"},
    "M57": {"name":"Ring Nebula",        "type":"Nebula",       "ra":"18h53m","dec":"+33°02'","constellation":"Lyra"},
    "M63": {"name":"Sunflower Galaxy",   "type":"Galaxy",       "ra":"13h15m","dec":"+42°01'","constellation":"Canes Venatici"},
    "M64": {"name":"Black Eye Galaxy",   "type":"Galaxy",       "ra":"12h56m","dec":"+21°41'","constellation":"Coma Berenices"},
    "M78": {"name":"Reflection Nebula",  "type":"Nebula",       "ra":"05h46m","dec":"+00°03'","constellation":"Orion"},
    "M81": {"name":"Bode's Galaxy",      "type":"Galaxy",       "ra":"09h55m","dec":"+69°04'","constellation":"Ursa Major"},
    "M82": {"name":"Cigar Galaxy",       "type":"Galaxy",       "ra":"09h55m","dec":"+69°41'","constellation":"Ursa Major"},
    "M97": {"name":"Owl Nebula",         "type":"Nebula",       "ra":"11h14m","dec":"+55°01'","constellation":"Ursa Major"},
    "M101":{"name":"Pinwheel Galaxy",    "type":"Galaxy",       "ra":"14h03m","dec":"+54°21'","constellation":"Ursa Major"},
    "M104":{"name":"Sombrero Galaxy",    "type":"Galaxy",       "ra":"12h40m","dec":"-11°37'","constellation":"Virgo"},
    "NGC7293":{"name":"Helix Nebula",   "type":"Nebula",       "ra":"22h29m","dec":"-20°50'","constellation":"Aquarius"},
    "NGC869": {"name":"Double Cluster h Persei","type":"Star Cluster","ra":"02h19m","dec":"+57°07'","constellation":"Perseus"},
    "IC1805":{"name":"Heart Nebula",    "type":"Nebula",       "ra":"02h32m","dec":"+61°27'","constellation":"Cassiopeia"},
    "IC1848":{"name":"Soul Nebula",     "type":"Nebula",       "ra":"02h51m","dec":"+60°26'","constellation":"Cassiopeia"},
    "IC434": {"name":"Horsehead Nebula","type":"Nebula",       "ra":"05h40m","dec":"-02°28'","constellation":"Orion"},
}

def _lookup_object(name: str) -> dict | None:
    name_upper = name.upper().replace(" ", "")
    return OBJECT_DB.get(name_upper) or OBJECT_DB.get(name.upper())


# ──────────────────────────────────────────
#  EQUIPMENT MANAGEMENT
# ──────────────────────────────────────────
def add_equipment():
    console.print(Rule("[bold yellow]🔧 ציוד חדש[/bold yellow]", style="yellow"))
    name   = Prompt.ask("שם הציוד")
    etype  = Prompt.ask("סוג", choices=["Telescope","Camera","Mount","Filter","Eyepiece","Accessory","Software"])
    brand  = Prompt.ask("יצרן")
    model  = Prompt.ask("דגם")
    specs  = Prompt.ask("מפרט טכני (אופציונלי)", default="")
    notes  = Prompt.ask("הערות", default="")

    conn = get_db()
    conn.execute("INSERT OR IGNORE INTO equipment (name,type,brand,model,specs,notes) VALUES (?,?,?,?,?,?)",
                 (name, etype, brand, model, specs, notes))
    conn.commit()
    conn.close()
    ok(f"'{name}' נוסף לציוד")


def list_equipment():
    conn = get_db()
    rows = conn.execute("SELECT id,name,type,brand,model,specs FROM equipment WHERE active=1").fetchall()
    conn.close()
    if not rows: warn("אין ציוד מוגדר"); return

    t = Table(title="[bold]🔧 הציוד שלי[/bold]", box=box.ROUNDED, border_style="yellow")
    t.add_column("ID",   width=5)
    t.add_column("שם",   style="cyan",  width=20)
    t.add_column("סוג",  style="yellow",width=14)
    t.add_column("יצרן", width=12)
    t.add_column("דגם",  width=16)
    t.add_column("מפרט", style="dim",   width=25)
    for r in rows:
        t.add_row(str(r[0]), r[1], r[2], r[3], r[4], r[5] or "—")
    console.print(t)


# ──────────────────────────────────────────
#  LOCATIONS
# ──────────────────────────────────────────
def add_location():
    name   = Prompt.ask("שם המיקום")
    lat    = float(Prompt.ask("קו רוחב"))
    lon    = float(Prompt.ask("קו אורך"))
    alt    = int(Prompt.ask("גובה (מ')", default="0"))
    bortle = int(Prompt.ask("Bortle ממוצע (1-9)", default="5"))
    notes  = Prompt.ask("הערות", default="")

    conn = get_db()
    conn.execute("INSERT OR IGNORE INTO locations (name,latitude,longitude,altitude_m,bortle_avg,notes) VALUES (?,?,?,?,?,?)",
                 (name, lat, lon, alt, bortle, notes))
    conn.commit()
    conn.close()
    ok(f"'{name}' נוסף למיקומים")


def list_locations():
    conn = get_db()
    rows = conn.execute("SELECT id,name,latitude,longitude,altitude_m,bortle_avg FROM locations").fetchall()
    conn.close()
    if not rows: warn("אין מיקומים שמורים"); return

    t = Table(title="[bold]📍 מיקומי צילום[/bold]", box=box.ROUNDED, border_style="green")
    t.add_column("ID");t.add_column("שם",style="cyan");t.add_column("קו רוחב")
    t.add_column("קו אורך");t.add_column("גובה");t.add_column("Bortle",style="yellow")
    for r in rows:
        t.add_row(str(r[0]),r[1],f"{r[2]:.4f}",f"{r[3]:.4f}",f"{r[4]}m",str(r[5]))
    console.print(t)


# ──────────────────────────────────────────
#  WISHLIST
# ──────────────────────────────────────────
def add_wishlist():
    name   = Prompt.ask("שם האובייקט")
    known  = _lookup_object(name)
    otype  = Prompt.ask("סוג", default=known.get("type","") if known else "")
    priority = int(Prompt.ask("עדיפות (1=גבוהה, 5=נמוכה)", default="3"))
    month  = Prompt.ask("חודש מומלץ לצילום", default="")
    notes  = Prompt.ask("הערות", default="")

    conn = get_db()
    conn.execute("INSERT INTO wishlist (object_name,object_type,priority,best_month,notes) VALUES (?,?,?,?,?)",
                 (name, otype, priority, month, notes))
    conn.commit()
    conn.close()
    ok(f"'{name}' נוסף לרשימת המשאלות")


def list_wishlist():
    conn = get_db()
    rows = conn.execute("""
        SELECT id,object_name,object_type,priority,best_month,notes,done
        FROM wishlist ORDER BY done, priority
    """).fetchall()
    conn.close()
    if not rows: warn("הרשימה ריקה"); return

    t = Table(title="[bold]⭐ רשימת משאלות[/bold]", box=box.ROUNDED, border_style="magenta")
    t.add_column("ID",width=5);t.add_column("אובייקט",style="cyan",width=16)
    t.add_column("סוג",width=14);t.add_column("עדיפות",width=9)
    t.add_column("חודש מומלץ",width=13);t.add_column("סטטוס",width=8)
    for r in rows:
        prio_str = "🔴" if r[3]==1 else "🟡" if r[3]==2 else "🟢" if r[3]>=4 else "⚪"
        status   = "[green]✓ בוצע[/green]" if r[6] else "[dim]ממתין[/dim]"
        t.add_row(str(r[0]),r[1],r[2] or "—",f"{prio_str} {r[3]}",r[4] or "—",status)
    console.print(t)

    if Confirm.ask("לסמן אובייקט כבוצע?", default=False):
        wid = int(Prompt.ask("ID"))
        conn = get_db()
        conn.execute("UPDATE wishlist SET done=1 WHERE id=?", (wid,))
        conn.commit()
        conn.close()
        ok("סומן כבוצע!")


# ──────────────────────────────────────────
#  STATISTICS
# ──────────────────────────────────────────
def show_stats():
    conn = get_db()

    total_sessions = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    total_targets  = conn.execute("SELECT COUNT(*) FROM targets").fetchone()[0]
    total_time_hr  = conn.execute("SELECT SUM(total_time_min)/60.0 FROM targets").fetchone()[0] or 0
    top_objects    = conn.execute("""
        SELECT object_name, COUNT(*) as cnt, SUM(total_time_min) as total
        FROM targets GROUP BY object_name ORDER BY cnt DESC LIMIT 5
    """).fetchall()
    by_type = conn.execute("""
        SELECT object_type, COUNT(*) FROM targets GROUP BY object_type ORDER BY COUNT(*) DESC
    """).fetchall()
    by_result = conn.execute("""
        SELECT result, COUNT(*) FROM targets GROUP BY result
    """).fetchall()
    best_bortle = conn.execute("""
        SELECT location, bortle, date FROM sessions ORDER BY bortle ASC LIMIT 1
    """).fetchone()
    top_filters = conn.execute("""
        SELECT filter_used, COUNT(*) FROM targets GROUP BY filter_used ORDER BY COUNT(*) DESC LIMIT 5
    """).fetchall()
    conn.close()

    # Summary panel
    summary = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
    summary.add_column(style="dim"); summary.add_column(style="bold white")
    summary.add_row("סשנים סה\"כ",  str(total_sessions))
    summary.add_row("יעדים צולמו",  str(total_targets))
    summary.add_row("זמן אינטגרציה", f"{total_time_hr:.1f} שעות")
    summary.add_row("ממוצע לסשן",   f"{total_time_hr/max(total_sessions,1):.1f} שעות")
    if best_bortle:
        summary.add_row("Bortle הטוב ביותר", f"{best_bortle[1]} — {best_bortle[0]}")

    console.print(Panel(summary, title="[bold purple]📊 סטטיסטיקות AstroLog[/bold purple]",
                        border_style="purple"))

    # Top objects
    if top_objects:
        t = Table(title="[bold]🔭 אובייקטים נצפים ביותר[/bold]",
                  box=box.SIMPLE, border_style="cyan")
        t.add_column("אובייקט",style="cyan");t.add_column("צילומים");t.add_column("זמן סה\"כ",style="green")
        for o in top_objects:
            t.add_row(o[0], str(o[1]), f"{(o[2] or 0)/60:.1f}h")
        console.print(t)

    # By type
    if by_type:
        t2 = Table(title="[bold]📋 לפי סוג[/bold]", box=box.SIMPLE)
        t2.add_column("סוג",style="yellow");t2.add_column("כמות")
        for r in by_type:
            t2.add_row(r[0] or "Unknown", str(r[1]))

        # By result
        t3 = Table(title="[bold]✅ לפי תוצאה[/bold]", box=box.SIMPLE)
        t3.add_column("תוצאה",style="white");t3.add_column("כמות")
        RESULT_COLORS = {"excellent":"green","good":"cyan","fair":"yellow","poor":"red","failed":"red dim","pending":"dim"}
        for r in by_result:
            c = RESULT_COLORS.get(r[0],"white")
            t3.add_row(f"[{c}]{r[0]}[/{c}]", str(r[1]))

        console.print(Columns([t2, t3]))

    # Top filters
    if top_filters:
        t4 = Table(title="[bold]🔴 פילטרים בשימוש[/bold]", box=box.SIMPLE)
        t4.add_column("פילטר",style="magenta");t4.add_column("שימושים")
        for r in top_filters:
            t4.add_row(r[0] or "None", str(r[1]))
        console.print(t4)


# ──────────────────────────────────────────
#  EXPORT
# ──────────────────────────────────────────
def export_session_report(session_id: int):
    conn = get_db()
    s = conn.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
    targets = conn.execute("SELECT * FROM targets WHERE session_id=?", (session_id,)).fetchall()
    conn.close()

    if not s:
        err(f"סשן #{session_id} לא נמצא"); return

    total_time = sum(t[16] or 0 for t in targets)
    report = f"""# AstroLog — סשן #{session_id}

**תאריך:** {s[1]}  
**מיקום:** {s[2]} ({s[3]:.4f}, {s[4]:.4f}) גובה {s[5]}מ'  
**Bortle:** {s[6]} — {BORTLE_DESC.get(s[6],'')}  
**Seeing:** {s[7]}/5 — {SEEING_DESC.get(s[7],'')}  
**שקיפות:** {s[8]}/5  
**מזג אוויר:** {s[9]}°C, לחות {s[10]}%, רוח {s[11]} קמ"ש  
**ירח:** {moon_phase_emoji(s[12] or '')} {s[12]}  
**זמן אינטגרציה כולל:** {total_time:.0f} דקות ({total_time/60:.1f} שעות)

---

## אובייקטים שצולמו

"""
    for t in targets:
        report += f"""### {t[2]} ({t[3]})
- **RA/Dec:** {t[4]} / {t[5]} | **קבוצת כוכבים:** {t[6]}
- **טלסקופ:** {t[7]} | **מצלמה:** {t[8]}
- **אורך מוקד:** {t[9]}מ"מ | **f/{t[10]}** | **ISO {t[11]}**
- **חשיפה:** {t[12]}s × {t[13]} פריימים = **{t[16]:.0f} דקות**
- **פילטר:** {t[14]} | **Stacking:** {t[15]} | **עיבוד:** {t[16]}
- **תוצאה:** {t[18]} | **דירוג:** {'★'*t[19]}
- **הערות:** {t[21] or '—'}

"""

    fname = f"astrolog_session_{session_id}_{s[1]}.md"
    Path(fname).write_text(report, encoding="utf-8")
    ok(f"דוח נשמר: [bold]{fname}[/bold]")


def export_csv():
    conn = get_db()
    rows = conn.execute("""
        SELECT s.date, s.location, s.bortle, t.object_name, t.object_type,
               t.exposure_s, t.frame_count, t.total_time_min, t.filter_used, t.result, t.rating
        FROM targets t JOIN sessions s ON s.id=t.session_id ORDER BY s.date DESC
    """).fetchall()
    conn.close()

    headers = "date,location,bortle,object,type,exposure_s,frames,total_min,filter,result,rating\n"
    lines   = "\n".join(",".join(str(v) for v in r) for r in rows)
    fname   = f"astrolog_export_{date.today().isoformat()}.csv"
    Path(fname).write_text(headers + lines, encoding="utf-8")
    ok(f"CSV נשמר: [bold]{fname}[/bold]")


# ──────────────────────────────────────────
#  OBJECT LOOKUP
# ──────────────────────────────────────────
def search_objects():
    query = Prompt.ask("חפש אובייקט (שם או RA/Dec)").upper()
    results = [(k,v) for k,v in OBJECT_DB.items()
               if query in k or query in v.get("name","").upper()
               or query in v.get("constellation","").upper()]

    if not results:
        warn("לא נמצאו תוצאות"); return

    t = Table(title=f"[bold]🔍 תוצאות עבור '{query}'[/bold]",
              box=box.ROUNDED, border_style="purple")
    t.add_column("קטלוג",style="cyan",width=10)
    t.add_column("שם",   style="white",width=22)
    t.add_column("סוג",  width=14)
    t.add_column("RA",   width=10)
    t.add_column("Dec",  width=12)
    t.add_column("קבוצה",width=14)
    for cat, obj in results:
        t.add_row(cat, obj.get("name",""), obj.get("type",""),
                  obj.get("ra",""), obj.get("dec",""), obj.get("constellation",""))
    console.print(t)


# ──────────────────────────────────────────
#  MAIN TUI
# ──────────────────────────────────────────
def banner():
    console.print(Panel.fit(
        "[bold purple]AstroLog 🔭[/bold purple] [dim]by rainbowcamel[/dim]\n\n"
        "[cyan]סשנים[/cyan] · [cyan]יעדים[/cyan] · [cyan]ציוד[/cyan] · "
        "[cyan]מיקומים[/cyan] · [cyan]רשימת משאלות[/cyan] · [cyan]סטטיסטיקות[/cyan]",
        border_style="purple", padding=(1,4)
    ))


def main():
    init_db()
    banner()

    while True:
        console.print()
        console.print(Rule("[bold purple]תפריט ראשי[/bold purple]", style="purple"))
        menu = Table(box=box.ROUNDED, border_style="purple",
                     show_header=False, padding=(0,2))
        menu.add_column("", style="bold purple", width=4, justify="center")
        menu.add_column("", style="bold white",  width=26)
        menu.add_column("", style="dim")

        menu.add_row("1",  "🌙 סשן חדש",          "תיעוד לילת צילום חדשה")
        menu.add_row("2",  "📋 רשימת סשנים",       "הצג את כל לילות הצילום")
        menu.add_row("3",  "🔭 יעד חדש",           "הוסף אובייקט שצולם")
        menu.add_row("4",  "📷 רשימת יעדים",       "הצג את כל האובייקטים")
        menu.add_row("5",  "🔧 ציוד חדש",          "הוסף טלסקופ/מצלמה/ציוד")
        menu.add_row("6",  "📦 רשימת ציוד",        "הצג את כל הציוד")
        menu.add_row("7",  "📍 מיקום חדש",         "שמור נקודת צילום")
        menu.add_row("8",  "🗺  רשימת מיקומים",    "הצג מיקומים שמורים")
        menu.add_row("9",  "⭐ רשימת משאלות",      "אובייקטים שרוצה לצלם")
        menu.add_row("10", "📊 סטטיסטיקות",        "נתונים וגרפים")
        menu.add_row("11", "🔍 חיפוש אובייקט",    "מאגר 25+ אובייקטים ידועים")
        menu.add_row("12", "📄 ייצוא דוח",         "Markdown לסשן / CSV כולל")
        menu.add_row("0",  "יציאה",                "")
        console.print(menu)

        choice = Prompt.ask("[purple]בחר[/purple]",
                            choices=[str(i) for i in range(13)], default="1")

        if choice == "0":
            console.print("\n[purple]Clear skies! ⭐[/purple]\n"); break

        console.print()
        try:
            if   choice == "1":  add_session()
            elif choice == "2":  list_sessions()
            elif choice == "3":  add_target()
            elif choice == "4":  list_targets()
            elif choice == "5":  add_equipment()
            elif choice == "6":  list_equipment()
            elif choice == "7":  add_location()
            elif choice == "8":  list_locations()
            elif choice == "9":  list_wishlist()
            elif choice == "10": show_stats()
            elif choice == "11": search_objects()
            elif choice == "12":
                exp = Prompt.ask("ייצוא", choices=["session","csv"], default="csv")
                if exp == "session":
                    list_sessions(5)
                    sid = int(Prompt.ask("ID סשן"))
                    export_session_report(sid)
                else:
                    export_csv()
        except KeyboardInterrupt:
            console.print("\n[dim]← תפריט[/dim]")
        except Exception as e:
            err(f"שגיאה: {e}")

        console.print()
        if not Confirm.ask("[dim]חזרה לתפריט?[/dim]", default=True):
            console.print("\n[purple]Clear skies! ⭐[/purple]\n"); break


if __name__ == "__main__":
    main()
