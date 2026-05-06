#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║             CTF Toolkit PRO — by rainbowcamel                   ║
║  + Auto-Solver · CTF Journal · RSA · Sniffer · Plugins · WAF   ║
╚══════════════════════════════════════════════════════════════════╝

Requirements:
    pip install rich requests pillow scapy sympy pycryptodome

New modules:
    autosolver  — זיהוי ופתרון אוטומטי
    journal     — יומן CTF + writeups
    rsa         — פענוח RSA
    sniffer     — ניחור רשת
    plugins     — מערכת plugins
    waf         — Payload encoder לעקיפת WAF
"""

import os, sys, re, json, math, base64, hashlib, string
import sqlite3, struct, time, importlib, inspect
import itertools, binascii
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.rule import Rule
from rich.syntax import Syntax
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn
from rich import box

console = Console()

def success(m): console.print(f"[bold green]✓[/bold green] {m}")
def error(m):   console.print(f"[bold red]✗[/bold red] {m}")
def info(m):    console.print(f"[bold cyan]→[/bold cyan] {m}")
def warn(m):    console.print(f"[bold yellow]⚠[/bold yellow] {m}")

def print_result(title, data, lang="text"):
    console.print(Panel(
        Syntax(str(data), lang, theme="monokai", word_wrap=True),
        title=f"[bold green]{title}[/bold green]", border_style="green"
    ))

def read_file(path):
    try: return Path(path).read_bytes()
    except Exception as e: error(f"קריאת קובץ: {e}"); return b""

# ══════════════════════════════════════════════════════
#  MODULE 1 — AUTO-SOLVER
# ══════════════════════════════════════════════════════

class AutoSolver:
    """
    מנסה לזהות אוטומטית את סוג הקידוד/הצפנה ולפתור.
    מריץ עשרות בדיקות ומחזיר את כל האפשרויות הסבירות.
    """

    SCORES = {}   # {method: (result, confidence)}

    @staticmethod
    def detect_and_solve(data: str) -> list[dict]:
        results = []
        d = data.strip()

        # ── Base64 ──
        if re.match(r'^[A-Za-z0-9+/]+=*$', d) and len(d) % 4 == 0:
            try:
                dec = base64.b64decode(d).decode(errors="replace")
                if AutoSolver._is_readable(dec):
                    results.append({"method": "Base64", "result": dec, "confidence": 0.9})
            except: pass

        # ── Base32 ──
        if re.match(r'^[A-Z2-7]+=*$', d):
            try:
                dec = base64.b32decode(d + "=" * ((8 - len(d) % 8) % 8)).decode(errors="replace")
                if AutoSolver._is_readable(dec):
                    results.append({"method": "Base32", "result": dec, "confidence": 0.85})
            except: pass

        # ── Hex ──
        clean_hex = d.replace(" ", "").replace("0x", "")
        if re.match(r'^[0-9a-fA-F]+$', clean_hex) and len(clean_hex) % 2 == 0:
            try:
                dec = bytes.fromhex(clean_hex).decode(errors="replace")
                if AutoSolver._is_readable(dec):
                    results.append({"method": "Hex", "result": dec, "confidence": 0.85})
            except: pass

        # ── ROT13 ──
        rot = AutoSolver._caesar(d, 13)
        if AutoSolver._is_readable(rot) and rot != d:
            results.append({"method": "ROT13", "result": rot, "confidence": 0.7})

        # ── Caesar brute ──
        for shift in range(1, 26):
            r = AutoSolver._caesar(d, shift)
            score = AutoSolver._english_score(r)
            if score > 0.65 and r != d:
                results.append({"method": f"Caesar (shift={shift})", "result": r, "confidence": round(score, 2)})

        # ── Morse ──
        if re.match(r'^[.\-/ ]+$', d):
            MORSE_REV = {
                '.-':'A','-...':'B','-.-.':'C','-..':'D','.':'E','..-.':'F',
                '--.':'G','....':'H','..':'I','.---':'J','-.-':'K','.-..':'L',
                '--':'M','-.':'N','---':'O','.--.':'P','--.-':'Q','.-.':'R',
                '...':'S','-':'T','..-':'U','...-':'V','.--':'W','-..-':'X',
                '-.--':'Y','--..':'Z','-----':'0','.----':'1','..---':'2',
                '...--':'3','....-':'4','.....':'5','-....':'6','--...':'7',
                '---..':'8','----.':'9','/':' ',
            }
            dec = "".join(MORSE_REV.get(w, "?") for w in d.split())
            if "?" not in dec:
                results.append({"method": "Morse", "result": dec, "confidence": 0.95})

        # ── Binary ──
        clean_bin = d.replace(" ", "")
        if re.match(r'^[01]+$', clean_bin) and len(clean_bin) % 8 == 0:
            try:
                dec = "".join(chr(int(clean_bin[i:i+8], 2)) for i in range(0, len(clean_bin), 8))
                if AutoSolver._is_readable(dec):
                    results.append({"method": "Binary", "result": dec, "confidence": 0.9})
            except: pass

        # ── URL decode ──
        if "%" in d:
            from urllib.parse import unquote
            dec = unquote(d)
            if dec != d:
                results.append({"method": "URL Decode", "result": dec, "confidence": 0.8})

        # ── Reversed ──
        rev = d[::-1]
        if AutoSolver._is_readable(rev) and AutoSolver._english_score(rev) > 0.5:
            results.append({"method": "Reversed", "result": rev, "confidence": 0.6})

        # ── Atbash ──
        atb = AutoSolver._atbash(d)
        if AutoSolver._is_readable(atb) and atb != d:
            results.append({"method": "Atbash", "result": atb, "confidence": 0.65})

        # ── JWT ──
        if d.count(".") == 2:
            try:
                parts = d.split(".")
                header = base64.urlsafe_b64decode(parts[0] + "==").decode()
                payload = base64.urlsafe_b64decode(parts[1] + "==").decode()
                results.append({"method": "JWT", "result": f"Header: {header}\nPayload: {payload}", "confidence": 0.95})
            except: pass

        # ── XOR single-byte ──
        try:
            raw = bytes.fromhex(clean_hex)
            for k in range(1, 256):
                dec_b = bytes(b ^ k for b in raw).decode(errors="replace")
                if AutoSolver._english_score(dec_b) > 0.75:
                    results.append({"method": f"XOR key=0x{k:02x}", "result": dec_b, "confidence": 0.7})
                    break
        except: pass

        # ── Find embedded flags ──
        flag_pat = re.findall(r'[A-Z]+\{[^}]+\}', d)
        for f in flag_pat:
            results.append({"method": "Flag Found", "result": f, "confidence": 1.0})

        return sorted(results, key=lambda x: -x["confidence"])

    @staticmethod
    def _caesar(text, shift):
        result = []
        for ch in text:
            if ch.isupper(): result.append(chr((ord(ch) - 65 + shift) % 26 + 65))
            elif ch.islower(): result.append(chr((ord(ch) - 97 + shift) % 26 + 97))
            else: result.append(ch)
        return "".join(result)

    @staticmethod
    def _atbash(text):
        result = []
        for ch in text:
            if ch.isupper(): result.append(chr(90 - (ord(ch) - 65)))
            elif ch.islower(): result.append(chr(122 - (ord(ch) - 97)))
            else: result.append(ch)
        return "".join(result)

    @staticmethod
    def _english_score(text: str) -> float:
        FREQ = "etaoinshrdlcumwfgypbvkjxqz"
        text = text.lower()
        letters = [c for c in text if c.isalpha()]
        if not letters: return 0.0
        score = sum(1 for c in letters if c in FREQ[:12]) / len(letters)
        printable = sum(1 for c in text if c in string.printable) / len(text)
        return (score + printable) / 2

    @staticmethod
    def _is_readable(text: str) -> bool:
        if not text: return False
        printable = sum(c in string.printable for c in text)
        return printable / len(text) > 0.85


def tui_autosolver():
    console.print(Rule("[bold yellow]🤖 Auto-Solver[/bold yellow]", style="yellow"))
    info("הדבק טקסט/קידוד/cipher ואני אנסה לזהות ולפתור אוטומטית")

    lines = []
    console.print("[dim]הכנס את הנתונים (שורה ריקה לסיום):[/dim]")
    while True:
        line = input()
        if not line: break
        lines.append(line)
    data = "\n".join(lines)

    if not data.strip():
        warn("אין נתונים"); return

    with console.status("[yellow]מנתח...[/yellow]", spinner="dots"):
        results = AutoSolver.detect_and_solve(data)

    if not results:
        warn("לא הצלחתי לזהות את הקידוד. נסה להזין בסעיפים ספציפיים.")
        return

    t = Table(title="[bold yellow]תוצאות Auto-Solver[/bold yellow]",
              box=box.ROUNDED, border_style="yellow", show_lines=True, expand=True)
    t.add_column("שיטה",        style="cyan",  width=22, no_wrap=True)
    t.add_column("Confidence",  style="white", width=12)
    t.add_column("תוצאה",       style="white", ratio=1)

    for r in results[:12]:
        conf = r["confidence"]
        color = "green" if conf > 0.85 else "yellow" if conf > 0.65 else "dim"
        t.add_row(r["method"], f"[{color}]{conf:.0%}[/{color}]", r["result"][:120])

    console.print(t)

    if results:
        best = results[0]
        console.print(f"\n[bold]✓ הניחוש הטוב ביותר:[/bold] [green]{best['method']}[/green]")
        print_result(best["method"], best["result"])


# ══════════════════════════════════════════════════════
#  MODULE 2 — CTF JOURNAL
# ══════════════════════════════════════════════════════

JOURNAL_DB = Path("ctf_journal.db")

def journal_init():
    conn = sqlite3.connect(JOURNAL_DB)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS competitions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE,
            date TEXT,
            team TEXT,
            notes TEXT
        );
        CREATE TABLE IF NOT EXISTS challenges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            comp_id INTEGER,
            title TEXT,
            category TEXT,
            difficulty TEXT,
            points INTEGER DEFAULT 0,
            status TEXT DEFAULT 'unsolved',
            flag TEXT,
            writeup TEXT,
            tools TEXT,
            time_spent INTEGER DEFAULT 0,
            solved_at TEXT,
            FOREIGN KEY(comp_id) REFERENCES competitions(id)
        );
    """)
    conn.commit()
    conn.close()

def journal_add_comp(name, date=None, team=None, notes=None):
    conn = sqlite3.connect(JOURNAL_DB)
    conn.execute("INSERT OR IGNORE INTO competitions (name,date,team,notes) VALUES (?,?,?,?)",
                 (name, date or datetime.now().strftime("%Y-%m-%d"), team, notes))
    conn.commit()
    conn.close()

def journal_list_comps():
    conn = sqlite3.connect(JOURNAL_DB)
    rows = conn.execute("""
        SELECT c.id, c.name, c.date,
               COUNT(ch.id) as total,
               SUM(CASE WHEN ch.status='solved' THEN 1 ELSE 0 END) as solved,
               SUM(CASE WHEN ch.status='solved' THEN ch.points ELSE 0 END) as pts
        FROM competitions c LEFT JOIN challenges ch ON ch.comp_id=c.id
        GROUP BY c.id ORDER BY c.date DESC
    """).fetchall()
    conn.close()
    return rows

def journal_add_challenge(comp_id, title, category, difficulty="medium", points=0):
    conn = sqlite3.connect(JOURNAL_DB)
    conn.execute("""INSERT INTO challenges (comp_id,title,category,difficulty,points)
                    VALUES (?,?,?,?,?)""", (comp_id, title, category, difficulty, points))
    conn.commit()
    conn.close()

def journal_solve(ch_id, flag, writeup=None, tools=None, time_spent=0):
    conn = sqlite3.connect(JOURNAL_DB)
    conn.execute("""UPDATE challenges SET status='solved', flag=?, writeup=?,
                    tools=?, time_spent=?, solved_at=? WHERE id=?""",
                 (flag, writeup, tools, time_spent, datetime.now().isoformat(), ch_id))
    conn.commit()
    conn.close()

def journal_stats(comp_id=None) -> dict:
    conn = sqlite3.connect(JOURNAL_DB)
    where = f"WHERE comp_id={comp_id}" if comp_id else ""
    stats = conn.execute(f"""
        SELECT COUNT(*) as total,
               SUM(CASE WHEN status='solved' THEN 1 ELSE 0 END) as solved,
               SUM(CASE WHEN status='solved' THEN points ELSE 0 END) as pts,
               SUM(time_spent) as total_time,
               category,
               COUNT(*) as cat_count
        FROM challenges {where}
    """).fetchone()
    conn.close()
    return {"total": stats[0], "solved": stats[1], "points": stats[2], "time": stats[3]}

def journal_export_writeup(ch_id: int) -> str:
    conn = sqlite3.connect(JOURNAL_DB)
    ch = conn.execute("""
        SELECT ch.title, ch.category, ch.difficulty, ch.points, ch.flag,
               ch.writeup, ch.tools, ch.time_spent, c.name
        FROM challenges ch JOIN competitions c ON ch.comp_id=c.id
        WHERE ch.id=?
    """, (ch_id,)).fetchone()
    conn.close()
    if not ch: return ""
    return f"""# {ch[0]}

**תחרות:** {ch[8]}  
**קטגוריה:** {ch[1]} | **רמה:** {ch[2]} | **נקודות:** {ch[3]}  
**זמן:** {ch[7]} דקות | **Flag:** `{ch[4]}`

## כלים ששימשו
{ch[6] or 'לא צוינו'}

## Writeup
{ch[5] or 'אין writeup עדיין'}
"""


def tui_journal():
    journal_init()
    console.print(Rule("[bold blue]📓 CTF Journal[/bold blue]", style="blue"))

    while True:
        menu = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
        menu.add_column("", style="bold purple", width=4)
        menu.add_column("", style="white", width=28)
        menu.add_row("1", "תחרויות — הצג הכל")
        menu.add_row("2", "הוסף תחרות חדשה")
        menu.add_row("3", "הוסף אתגר")
        menu.add_row("4", "סמן אתגר כפתור")
        menu.add_row("5", "סטטיסטיקות")
        menu.add_row("6", "ייצא Writeup (Markdown)")
        menu.add_row("0", "חזור לתפריט הראשי")
        console.print(menu)

        choice = Prompt.ask("[blue]בחר[/blue]", choices=["0","1","2","3","4","5","6"])
        if choice == "0": raise _BackToMenu()

        elif choice == "1":
            rows = journal_list_comps()
            if not rows: info("אין תחרויות עדיין"); continue
            t = Table(box=box.ROUNDED, border_style="blue")
            t.add_column("ID", width=5); t.add_column("שם", style="cyan")
            t.add_column("תאריך"); t.add_column("אתגרים"); t.add_column("פתורים")
            t.add_column("נקודות", style="green")
            for r in rows:
                t.add_row(str(r[0]), r[1], r[2], str(r[3]), str(r[4] or 0), str(r[5] or 0))
            console.print(t)

        elif choice == "2":
            name = Prompt.ask("שם התחרות")
            date = Prompt.ask("תאריך", default=datetime.now().strftime("%Y-%m-%d"))
            team = Prompt.ask("שם הקבוצה", default="")
            journal_add_comp(name, date, team)
            success(f"תחרות '{name}' נוספה")

        elif choice == "3":
            comps = journal_list_comps()
            if not comps: warn("הוסף תחרות קודם"); continue
            for r in comps: console.print(f"  {r[0]}. {r[1]}")
            comp_id = int(Prompt.ask("ID תחרות"))
            title    = Prompt.ask("שם האתגר")
            category = Prompt.ask("קטגוריה", default="misc")
            diff     = Prompt.ask("רמה", choices=["easy","medium","hard","insane"], default="medium")
            pts      = int(Prompt.ask("נקודות", default="100"))
            journal_add_challenge(comp_id, title, category, diff, pts)
            success(f"אתגר '{title}' נוסף")

        elif choice == "4":
            conn = sqlite3.connect(JOURNAL_DB)
            chs = conn.execute("SELECT id,title,category FROM challenges WHERE status!='solved'").fetchall()
            conn.close()
            if not chs: info("כל האתגרים כבר פתורים!"); continue
            for c in chs: console.print(f"  {c[0]}. [{c[2]}] {c[1]}")
            ch_id   = int(Prompt.ask("ID אתגר"))
            flag    = Prompt.ask("Flag")
            writeup = Prompt.ask("Writeup קצר (אופציונלי)", default="")
            tools   = Prompt.ask("כלים ששימשו (אופציונלי)", default="")
            mins    = int(Prompt.ask("זמן בדקות", default="0"))
            journal_solve(ch_id, flag, writeup, tools, mins)
            success("🚩 פתרון נשמר!")

        elif choice == "5":
            comps = journal_list_comps()
            stats = journal_stats()
            t = Table(box=box.SIMPLE, show_header=False)
            t.add_column(style="dim"); t.add_column(style="bold white")
            t.add_row("סה״כ אתגרים", str(stats["total"]))
            t.add_row("פתורים", f"[green]{stats['solved']}[/green]")
            rate = f"{stats['solved']/stats['total']:.0%}" if stats["total"] else "0%"
            t.add_row("אחוז פתרון", rate)
            t.add_row("נקודות", str(stats["points"]))
            t.add_row("זמן כולל", f"{stats['time'] or 0} דקות")
            console.print(Panel(t, title="[blue]📊 סטטיסטיקות[/blue]", border_style="blue"))

        elif choice == "6":
            conn = sqlite3.connect(JOURNAL_DB)
            chs = conn.execute("SELECT id,title FROM challenges WHERE status='solved'").fetchall()
            conn.close()
            if not chs: warn("אין אתגרים פתורים"); continue
            for c in chs: console.print(f"  {c[0]}. {c[1]}")
            ch_id = int(Prompt.ask("ID אתגר"))
            md = journal_export_writeup(ch_id)
            fname = f"writeup_{ch_id}.md"
            Path(fname).write_text(md, encoding="utf-8")
            success(f"Writeup נשמר ב-[bold]{fname}[/bold]")
            console.print(Panel(md[:500], border_style="dim"))


# ══════════════════════════════════════════════════════
#  MODULE 3 — RSA CRACKER
# ══════════════════════════════════════════════════════

class RSACracker:
    """פענוח RSA — factoring, small exponent, common attacks."""

    @staticmethod
    def factor_small(n: int) -> tuple[int,int] | None:
        """מנסה פיצול לn קטן."""
        if n % 2 == 0: return (2, n // 2)
        for p in range(3, min(1_000_000, int(n**0.5) + 2), 2):
            if n % p == 0:
                return (p, n // p)
        return None

    @staticmethod
    def factor_fermat(n: int, max_iter: int = 100_000) -> tuple[int,int] | None:
        """Fermat factoring — טוב לp,q קרובים."""
        a = math.isqrt(n) + 1
        for _ in range(max_iter):
            b2 = a * a - n
            b = math.isqrt(b2)
            if b * b == b2:
                return (a - b, a + b)
            a += 1
        return None

    @staticmethod
    def factor_online(n: int) -> tuple[int,int] | None:
        """מנסה factordb.com API."""
        try:
            import requests
            resp = requests.get(f"http://factordb.com/api?query={n}", timeout=5)
            data = resp.json()
            if data.get("status") in ("FF", "P", "CF"):
                factors = data.get("factors", [])
                if len(factors) >= 2:
                    p = int(factors[0][0])
                    q = int(factors[1][0])
                    return (p, q)
        except: pass
        return None

    @staticmethod
    def egcd(a, b):
        if a == 0: return b, 0, 1
        g, x, y = RSACracker.egcd(b % a, a)
        return g, y - (b // a) * x, x

    @staticmethod
    def modinv(e, phi):
        g, x, _ = RSACracker.egcd(e % phi, phi)
        if g != 1: raise ValueError("No modular inverse")
        return x % phi

    @staticmethod
    def decrypt(n: int, e: int, c: int, p: int = None, q: int = None) -> str | None:
        """מפענח ciphertext RSA."""
        if p is None or q is None:
            info("מנסה לפצל n...")
            # Try multiple methods
            factors = (RSACracker.factor_small(n) or
                      RSACracker.factor_fermat(n) or
                      RSACracker.factor_online(n))
            if not factors:
                error("לא הצלחתי לפצל את n. נסה עם p ו-q ידנית.")
                return None
            p, q = factors
            success(f"p = {p}\nq = {q}")

        phi = (p - 1) * (q - 1)
        try:
            d = RSACracker.modinv(e, phi)
            m = pow(c, d, n)
            m_bytes = m.to_bytes((m.bit_length() + 7) // 8, "big")
            return m_bytes.decode(errors="replace")
        except Exception as ex:
            error(f"פענוח נכשל: {ex}")
            return None

    @staticmethod
    def small_e_attack(c: int, e: int = 3) -> str | None:
        """Small public exponent attack — כשm^e < n."""
        # Try c^(1/e) directly
        root = round(c ** (1/e))
        for delta in range(-100, 101):
            candidate = root + delta
            if candidate ** e == c:
                m = candidate
                m_bytes = m.to_bytes((m.bit_length() + 7) // 8, "big")
                return m_bytes.decode(errors="replace")
        return None

    @staticmethod
    def wiener_attack(n: int, e: int) -> int | None:
        """Wiener's attack — כשd קטן."""
        def continued_fraction(num, den):
            while den:
                yield num // den
                num, den = den, num % den

        def convergents(cf):
            n0, n1, d0, d1 = 1, 0, 0, 1
            for a in cf:
                n0, n1 = a * n0 + n1, n0
                d0, d1 = a * d0 + d1, d0
                yield n0, d0

        for k, d in convergents(continued_fraction(e, n)):
            if k == 0: continue
            phi_candidate = (e * d - 1) // k
            b = n - phi_candidate + 1
            disc = b * b - 4 * n
            if disc >= 0:
                sqrt_disc = math.isqrt(disc)
                if sqrt_disc * sqrt_disc == disc:
                    return d
        return None


def tui_rsa():
    console.print(Rule("[bold red]🔑 RSA Cracker[/bold red]", style="red"))
    modes = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
    modes.add_column("", style="bold purple", width=4)
    modes.add_column("", style="white", width=28)
    modes.add_column("", style="dim")
    modes.add_row("1", "פענוח מלא (n,e,c)",    "מנסה לפצל n ומפענח")
    modes.add_row("2", "פענוח עם p,q",          "p ו-q ידועים")
    modes.add_row("3", "Small e attack",         "כשe קטן (e=3)")
    modes.add_row("4", "Wiener attack",          "כשd קטן")
    modes.add_row("5", "ייצור מפתחות RSA",      "demo בלבד")
    console.print(modes)
    choice = Prompt.ask("[purple]בחר[/purple]", choices=["1","2","3","4","5"], default="1")

    if choice in ("1","2"):
        n = int(Prompt.ask("n"))
        e = int(Prompt.ask("e", default="65537"))
        c = int(Prompt.ask("c (ciphertext)"))
        if choice == "2":
            p = int(Prompt.ask("p"))
            q = int(Prompt.ask("q"))
            result = RSACracker.decrypt(n, e, c, p, q)
        else:
            result = RSACracker.decrypt(n, e, c)
        if result:
            print_result("🚩 הודעה מפוענחת", result)
    elif choice == "3":
        c = int(Prompt.ask("c"))
        e = int(Prompt.ask("e", default="3"))
        result = RSACracker.small_e_attack(c, e)
        if result: print_result("Small-e result", result)
        else: warn("לא הצליח. ייתכן שנדרש n ידוע.")
    elif choice == "4":
        n = int(Prompt.ask("n"))
        e = int(Prompt.ask("e"))
        d = RSACracker.wiener_attack(n, e)
        if d: success(f"d = {d}")
        else: warn("Wiener attack לא הצליח — d כנראה לא קטן מספיק")
    elif choice == "5":
        bits = int(Prompt.ask("גודל מפתח (bits)", default="512"))
        try:
            from Crypto.PublicKey import RSA
            key = RSA.generate(bits)
            console.print(f"n = {key.n}\ne = {key.e}\nd = {key.d}\np = {key.p}\nq = {key.q}")
        except ImportError:
            warn("pip install pycryptodome")


# ══════════════════════════════════════════════════════
#  MODULE 4 — NETWORK SNIFFER
# ══════════════════════════════════════════════════════

class Sniffer:
    """ניחור פקטות בזמן אמת + פענוח."""

    @staticmethod
    def sniff_and_display(interface: str = None, count: int = 50,
                          filter_str: str = "", stop_event=None):
        try:
            from scapy.all import sniff, IP, TCP, UDP, DNS, Raw, DNSQR
        except ImportError:
            error("pip install scapy"); return

        captured = []
        t = Table(title="[bold]📡 Captured Packets[/bold]",
                  box=box.SIMPLE, border_style="cyan", expand=True)
        t.add_column("#",       width=5)
        t.add_column("Time",    width=10)
        t.add_column("Src",     width=22)
        t.add_column("Dst",     width=22)
        t.add_column("Proto",   width=8)
        t.add_column("Info",    ratio=1)

        console.print("[dim]מתחיל ניחור... Ctrl+C לעצירה[/dim]\n")

        def handle(pkt):
            if stop_event and stop_event.is_set(): return
            captured.append(pkt)
            i = len(captured)
            ts = datetime.now().strftime("%H:%M:%S")

            src = dst = proto = info = "—"

            if IP in pkt:
                src = pkt[IP].src
                dst = pkt[IP].dst
                if TCP in pkt:
                    proto = "TCP"
                    sp, dp = pkt[TCP].sport, pkt[TCP].dport
                    info  = f"{sp}→{dp}"
                    if Raw in pkt:
                        raw = pkt[Raw].load[:60].decode(errors="replace").replace("\n"," ")
                        info += f" | {raw}"
                elif UDP in pkt:
                    proto = "UDP"
                    if DNS in pkt and DNSQR in pkt:
                        proto = "DNS"
                        info  = pkt[DNSQR].qname.decode(errors="ignore")
                    else:
                        info = f"{pkt[UDP].sport}→{pkt[UDP].dport}"

            color = {"TCP":"cyan","UDP":"yellow","DNS":"green"}.get(proto, "white")
            t.add_row(str(i), ts, src, dst, f"[{color}]{proto}[/{color}]", info[:80])
            console.clear()
            console.print(t)

        try:
            kwargs = {"prn": handle, "count": count, "store": False}
            if interface: kwargs["iface"] = interface
            if filter_str: kwargs["filter"] = filter_str
            from scapy.all import sniff
            sniff(**kwargs)
        except KeyboardInterrupt:
            pass
        except PermissionError:
            error("נדרשות הרשאות root/admin לניחור פקטות")
        finally:
            console.print(f"\n[green]✓ נלכדו {len(captured)} פקטות[/green]")
            if captured and Confirm.ask("לשמור ל-PCAP?"):
                try:
                    from scapy.all import wrpcap
                    fname = f"capture_{datetime.now().strftime('%H%M%S')}.pcap"
                    wrpcap(fname, captured)
                    success(f"נשמר: {fname}")
                except Exception as ex:
                    error(str(ex))

    @staticmethod
    def analyze_pcap(path: str):
        """ניתוח קובץ PCAP קיים."""
        try:
            from scapy.all import rdpcap, IP, TCP, UDP, Raw, DNS, DNSQR
        except ImportError:
            error("pip install scapy"); return

        pkts = rdpcap(path)
        info(f"נטענו {len(pkts)} פקטות")

        # Stats
        protos, ips, ports = {}, {}, {}
        credentials = []

        for pkt in pkts:
            if IP in pkt:
                src = pkt[IP].src
                ips[src] = ips.get(src, 0) + 1

                if TCP in pkt:
                    protos["TCP"] = protos.get("TCP", 0) + 1
                    dp = pkt[TCP].dport
                    ports[dp] = ports.get(dp, 0) + 1

                    if Raw in pkt:
                        raw = pkt[Raw].load.decode(errors="ignore")
                        # Hunt for credentials
                        for pattern in [r"(?i)password[:=]\s*(\S+)", r"(?i)pass[:=]\s*(\S+)",
                                        r"(?i)Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)"]:
                            for m in re.findall(pattern, raw):
                                credentials.append({"port": dp, "data": m[:50]})

                elif UDP in pkt:
                    protos["UDP"] = protos.get("UDP", 0) + 1
                    if DNS in pkt and DNSQR in pkt:
                        protos["DNS"] = protos.get("DNS", 0) + 1

        # Display stats
        t = Table(box=box.ROUNDED, border_style="cyan")
        t.add_column("Protocol"); t.add_column("Count")
        for k, v in sorted(protos.items(), key=lambda x: -x[1]):
            t.add_row(k, str(v))
        console.print(t)

        # Top IPs
        t2 = Table(title="Top IPs", box=box.SIMPLE)
        t2.add_column("IP", style="cyan"); t2.add_column("Packets")
        for ip, cnt in sorted(ips.items(), key=lambda x: -x[1])[:10]:
            t2.add_row(ip, str(cnt))
        console.print(t2)

        if credentials:
            warn(f"⚠ נמצאו {len(credentials)} credentials אפשריים:")
            for c in credentials[:10]:
                console.print(f"  Port {c['port']}: [red]{c['data']}[/red]")


def tui_sniffer():
    console.print(Rule("[bold cyan]📡 Network Sniffer[/bold cyan]", style="cyan"))
    modes = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
    modes.add_column("", style="bold purple", width=4)
    modes.add_column("", style="white", width=24)
    modes.add_column("", style="dim")
    modes.add_row("1", "ניחור חי",         "לכידת פקטות בזמן אמת")
    modes.add_row("2", "ניתוח PCAP",       "ניתוח קובץ קיים")
    console.print(modes)
    choice = Prompt.ask("[purple]בחר[/purple]", choices=["1","2"], default="1")

    if choice == "1":
        iface  = Prompt.ask("ממשק רשת (ריק = ברירת מחדל)", default="")
        count  = int(Prompt.ask("מספר פקטות", default="50"))
        filt   = Prompt.ask("BPF filter (לדוגמה: tcp port 80)", default="")
        Sniffer.sniff_and_display(iface or None, count, filt)
    elif choice == "2":
        path = Prompt.ask("נתיב PCAP")
        Sniffer.analyze_pcap(path)


# ══════════════════════════════════════════════════════
#  MODULE 5 — PLUGIN SYSTEM
# ══════════════════════════════════════════════════════

PLUGINS_DIR = Path("ctf_plugins")

PLUGIN_TEMPLATE = '''#!/usr/bin/env python3
"""
CTF Toolkit Plugin — My Custom Tool
"""

# metadata (חובה)
PLUGIN_NAME     = "My Tool"
PLUGIN_VERSION  = "1.0"
PLUGIN_CATEGORY = "misc"          # crypto / stego / web / binary / misc
PLUGIN_AUTHOR   = "rainbowcamel"
PLUGIN_DESC     = "תיאור קצר של הכלי"

def run(args: dict) -> str:
    """
    הפונקציה הראשית. מקבל dict עם ארגומנטים ומחזיר string.
    args מכיל לפחות: {"input": "..."} 
    """
    text = args.get("input", "")
    # ← כאן הלוגיקה שלך
    return f"[{PLUGIN_NAME}] תוצאה: {text[::-1]}"  # דוגמה: הפוך טקסט


def tui(console_ref):
    """
    אופציונלי — ממשק TUI מותאם אישית.
    אם לא מוגדר, הtoolkit ישתמש בממשק הגנרי.
    """
    from rich.prompt import Prompt
    text = Prompt.ask("הכנס טקסט")
    result = run({"input": text})
    console_ref.print(f"[green]{result}[/green]")
'''


class PluginSystem:
    """מערכת plugins דינמית."""

    @staticmethod
    def init():
        PLUGINS_DIR.mkdir(exist_ok=True)
        # Create example plugin if empty
        example = PLUGINS_DIR / "example_reverse.py"
        if not example.exists():
            example.write_text(PLUGIN_TEMPLATE, encoding="utf-8")
            success(f"נוצר plugin לדוגמה: {example}")

    @staticmethod
    def list_plugins() -> list[dict]:
        plugins = []
        for f in PLUGINS_DIR.glob("*.py"):
            if f.name.startswith("_"): continue
            try:
                spec = importlib.util.spec_from_file_location(f.stem, f)
                mod  = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                plugins.append({
                    "file":     f.name,
                    "name":     getattr(mod, "PLUGIN_NAME",     f.stem),
                    "version":  getattr(mod, "PLUGIN_VERSION",  "?"),
                    "category": getattr(mod, "PLUGIN_CATEGORY", "misc"),
                    "author":   getattr(mod, "PLUGIN_AUTHOR",   "?"),
                    "desc":     getattr(mod, "PLUGIN_DESC",     ""),
                    "_mod":     mod,
                })
            except Exception as e:
                warn(f"שגיאה בטעינת {f.name}: {e}")
        return plugins

    @staticmethod
    def run_plugin(plugin: dict, args: dict) -> str:
        try:
            return plugin["_mod"].run(args)
        except Exception as e:
            return f"[שגיאה: {e}]"

    @staticmethod
    def create_plugin(name: str, category: str, author: str, desc: str):
        fname = PLUGINS_DIR / f"{name.lower().replace(' ','_')}.py"
        content = PLUGIN_TEMPLATE \
            .replace('My Tool', name) \
            .replace('misc', category) \
            .replace('rainbowcamel', author) \
            .replace('תיאור קצר של הכלי', desc)
        fname.write_text(content, encoding="utf-8")
        success(f"Plugin נוצר: {fname}")
        return fname


def tui_plugins():
    PluginSystem.init()
    console.print(Rule("[bold magenta]🔌 Plugin System[/bold magenta]", style="magenta"))

    while True:
        menu = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
        menu.add_column("", style="bold purple", width=4)
        menu.add_column("", style="white")
        menu.add_row("1", "הצג plugins מותקנים")
        menu.add_row("2", "הרץ plugin")
        menu.add_row("3", "צור plugin חדש")
        menu.add_row("4", "פתח תיקיית plugins")
        menu.add_row("0", "חזור לתפריט הראשי")
        console.print(menu)

        choice = Prompt.ask("[magenta]בחר[/magenta]", choices=["0","1","2","3","4"])
        if choice == "0": raise _BackToMenu()

        elif choice == "1":
            plugins = PluginSystem.list_plugins()
            if not plugins: info(f"אין plugins. שמור קבצי .py ב-{PLUGINS_DIR}/"); continue
            t = Table(box=box.ROUNDED, border_style="magenta")
            t.add_column("#", width=4); t.add_column("שם", style="cyan")
            t.add_column("קטגוריה"); t.add_column("גרסה"); t.add_column("מחבר")
            t.add_column("תיאור", style="dim")
            for i, p in enumerate(plugins, 1):
                t.add_row(str(i), p["name"], p["category"], p["version"], p["author"], p["desc"])
            console.print(t)

        elif choice == "2":
            plugins = PluginSystem.list_plugins()
            if not plugins: warn("אין plugins"); continue
            for i, p in enumerate(plugins, 1): console.print(f"  {i}. {p['name']}")
            idx = int(Prompt.ask("מספר plugin")) - 1
            plugin = plugins[idx]

            # Check for custom TUI
            if hasattr(plugin["_mod"], "tui"):
                try: plugin["_mod"].tui(console)
                except Exception as e: error(str(e))
            else:
                inp = Prompt.ask("קלט")
                result = PluginSystem.run_plugin(plugin, {"input": inp})
                print_result(plugin["name"], result)

        elif choice == "3":
            name     = Prompt.ask("שם Plugin")
            category = Prompt.ask("קטגוריה", choices=["crypto","stego","web","binary","misc"], default="misc")
            author   = Prompt.ask("מחבר", default="rainbowcamel")
            desc     = Prompt.ask("תיאור קצר")
            fname    = PluginSystem.create_plugin(name, category, author, desc)
            info(f"ערוך את {fname} ו-reload")

        elif choice == "4":
            os.makedirs(PLUGINS_DIR, exist_ok=True)
            info(f"תיקיית plugins: [bold]{PLUGINS_DIR.resolve()}[/bold]")


# ══════════════════════════════════════════════════════
#  MODULE 6 — PAYLOAD ENCODER (WAF Bypass)
# ══════════════════════════════════════════════════════

class PayloadEncoder:
    """טרנספורמציות מתקדמות לescape WAF."""

    # ── HTML Encoding ──
    @staticmethod
    def html_encode(payload: str, full: bool = False) -> str:
        if full:
            return "".join(f"&#{ord(c)};" for c in payload)
        return payload.replace("<","&lt;").replace(">","&gt;").replace('"',"&quot;").replace("'","&#39;")

    @staticmethod
    def html_encode_hex(payload: str) -> str:
        return "".join(f"&#x{ord(c):02x};" for c in payload)

    # ── URL Encoding ──
    @staticmethod
    def url_encode_full(payload: str) -> str:
        return "".join(f"%{ord(c):02X}" for c in payload)

    @staticmethod
    def url_encode_double(payload: str) -> str:
        return "".join(f"%25{ord(c):02X}" for c in payload)

    @staticmethod
    def url_encode_unicode(payload: str) -> str:
        return "".join(f"%u{ord(c):04X}" for c in payload)

    # ── JS Encoding ──
    @staticmethod
    def js_unicode(payload: str) -> str:
        return "".join(f"\\u{ord(c):04x}" for c in payload)

    @staticmethod
    def js_octal(payload: str) -> str:
        return "".join(f"\\{ord(c):o}" for c in payload)

    @staticmethod
    def js_hex(payload: str) -> str:
        return "".join(f"\\x{ord(c):02x}" for c in payload)

    # ── SQL Encoding ──
    @staticmethod
    def sql_hex(payload: str) -> str:
        return "0x" + payload.encode().hex()

    @staticmethod
    def sql_char(payload: str) -> str:
        return "CHAR(" + ",".join(str(ord(c)) for c in payload) + ")"

    @staticmethod
    def sql_comment_bypass(payload: str) -> str:
        """הוסף /*! */ comments לעקיפת WAF בסיסי."""
        return payload.replace(" ", "/**/").replace("OR","||").replace("AND","&&")

    # ── Case Variation ──
    @staticmethod
    def mixed_case(payload: str) -> list[str]:
        """מייצר וריאציות של אותיות גדולות וקטנות."""
        variants = set()
        for combo in itertools.product(*[(c.lower(), c.upper()) if c.isalpha() else [c] for c in payload]):
            variants.add("".join(combo))
        return list(variants)[:20]

    # ── Whitespace Bypass ──
    @staticmethod
    def whitespace_bypass(payload: str) -> list[str]:
        """מחליף רווחים בחלופות."""
        replacements = ["%09", "%0a", "%0d", "%0b", "%0c", "/**/", "+", "%20"]
        return [payload.replace(" ", r) for r in replacements]

    # ── Encoding Chains ──
    @staticmethod
    def double_encode(payload: str) -> str:
        single = PayloadEncoder.url_encode_full(payload)
        return PayloadEncoder.url_encode_full(single)

    @staticmethod
    def base64_js(payload: str) -> str:
        """payload כJS eval+atob."""
        b64 = base64.b64encode(payload.encode()).decode()
        return f'eval(atob("{b64}"))'

    @staticmethod
    def generate_all(payload: str) -> dict[str, str | list]:
        return {
            "Original":          payload,
            "HTML entities":     PayloadEncoder.html_encode(payload, full=True),
            "HTML hex":          PayloadEncoder.html_encode_hex(payload),
            "URL full":          PayloadEncoder.url_encode_full(payload),
            "URL double":        PayloadEncoder.url_encode_double(payload),
            "URL unicode":       PayloadEncoder.url_encode_unicode(payload),
            "JS \\uXXXX":        PayloadEncoder.js_unicode(payload),
            "JS \\xXX":          PayloadEncoder.js_hex(payload),
            "SQL hex":           PayloadEncoder.sql_hex(payload),
            "SQL CHAR()":        PayloadEncoder.sql_char(payload),
            "SQL comment bypass":PayloadEncoder.sql_comment_bypass(payload),
            "Base64 JS eval":    PayloadEncoder.base64_js(payload),
            "Double URL encode": PayloadEncoder.double_encode(payload),
            "Whitespace bypass": PayloadEncoder.whitespace_bypass(payload),
        }


def tui_waf():
    console.print(Rule("[bold orange1]🛡 WAF Bypass Encoder[/bold orange1]", style="orange1"))
    payload = Prompt.ask("[orange1]Payload מקורי[/orange1]")

    modes = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
    modes.add_column("", style="bold purple", width=4)
    modes.add_column("", style="white", width=22)
    modes.add_column("", style="dim")
    modes.add_row("1", "הכל",              "כל הטרנספורמציות")
    modes.add_row("2", "HTML encoding",    "entities, hex")
    modes.add_row("3", "URL encoding",     "single, double, unicode")
    modes.add_row("4", "JavaScript",       "\\uXXXX, \\xXX, eval+atob")
    modes.add_row("5", "SQL bypass",       "hex, CHAR(), comments")
    modes.add_row("6", "Case variation",   "מיקס אותיות גדולות/קטנות")
    modes.add_row("7", "Whitespace",       "החלפת רווחים")
    console.print(modes)
    choice = Prompt.ask("[orange1]בחר[/orange1]",
                        choices=["1","2","3","4","5","6","7"], default="1")

    if choice == "1":
        results = PayloadEncoder.generate_all(payload)
        t = Table(box=box.ROUNDED, border_style="orange1", show_lines=True, expand=True)
        t.add_column("שיטה",   style="cyan",  width=22, no_wrap=True)
        t.add_column("Encoded", style="white", ratio=1)
        for k, v in results.items():
            if isinstance(v, list):
                t.add_row(k, "\n".join(v[:4]))
            else:
                t.add_row(k, str(v)[:200])
        console.print(t)

        if Confirm.ask("לשמור לקובץ?"):
            out = "\n\n".join(f"=== {k} ===\n{v if isinstance(v,str) else chr(10).join(v)}"
                              for k, v in results.items())
            fname = f"waf_payloads_{datetime.now().strftime('%H%M%S')}.txt"
            Path(fname).write_text(out, encoding="utf-8")
            success(f"נשמר: {fname}")

    elif choice == "2":
        print_result("HTML entities",     PayloadEncoder.html_encode(payload, True))
        print_result("HTML hex",          PayloadEncoder.html_encode_hex(payload))
    elif choice == "3":
        print_result("URL full",          PayloadEncoder.url_encode_full(payload))
        print_result("URL double",        PayloadEncoder.url_encode_double(payload))
        print_result("URL unicode",       PayloadEncoder.url_encode_unicode(payload))
    elif choice == "4":
        print_result("JS \\uXXXX",        PayloadEncoder.js_unicode(payload))
        print_result("JS \\xXX",          PayloadEncoder.js_hex(payload))
        print_result("Base64 eval",       PayloadEncoder.base64_js(payload))
    elif choice == "5":
        print_result("SQL hex",           PayloadEncoder.sql_hex(payload))
        print_result("SQL CHAR()",        PayloadEncoder.sql_char(payload))
        print_result("Comment bypass",    PayloadEncoder.sql_comment_bypass(payload))
    elif choice == "6":
        variants = PayloadEncoder.mixed_case(payload)
        print_result(f"Case variants ({len(variants)})", "\n".join(variants))
    elif choice == "7":
        variants = PayloadEncoder.whitespace_bypass(payload)
        print_result("Whitespace bypass", "\n".join(variants))


# ══════════════════════════════════════════════════════
#  MAIN TUI
# ══════════════════════════════════════════════════════


# ══════════════════════════════════════════════════════
#  SAFE RUNNER & NAVIGATION HELPERS
# ══════════════════════════════════════════════════════

class _BackToMenu(Exception):
    """Exception להחזרה לתפריט הראשי מכל מקום."""
    pass


def safe_run(func, *args, **kwargs):
    """
    מריץ פונקציה בבטחה:
      - שגיאות טכניות → warning + המשך
      - KeyboardInterrupt → חזרה לתפריט
      - _BackToMenu → חזרה לתפריט
    מחזיר True אם הצליח, False אם נכשל.
    """
    try:
        func(*args, **kwargs)
        return True
    except _BackToMenu:
        return False
    except KeyboardInterrupt:
        console.print("\n[dim]← חזרה לתפריט[/dim]")
        return False
    except ImportError as e:
        warn(f"חסרה ספרייה: {e} — מדלג")
        return False
    except Exception as e:
        warn(f"שגיאה לא צפויה: {e} — מדלג")
        return False


def menu_prompt(question: str = "מה הבא?") -> str:
    """
    מציג שאלת ניווט אחרי כל פעולה.
    מחזיר: 'menu' | 'repeat' | 'exit'
    """
    console.print()
    t = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    t.add_column("", style="bold purple", width=4)
    t.add_column("", style="white")
    t.add_row("M", "חזור לתפריט הראשי")
    t.add_row("R", "חזור על הפעולה שוב")
    t.add_row("Q", "יציאה מהתוכנה")
    console.print(t)
    choice = Prompt.ask("[purple]בחר[/purple]",
                        choices=["m","M","r","R","q","Q"],
                        default="m").lower()
    return {"m": "menu", "r": "repeat", "q": "exit"}[choice]


def sub_menu_prompt() -> bool:
    """
    מציג בתפריטים פנימיים — רק 'חזור לתפריט משנה' / 'תפריט ראשי'.
    מחזיר True = המשך בתפריט משנה, False = יציאה לתפריט ראשי.
    """
    console.print()
    choice = Prompt.ask(
        "[dim]  [M] תפריט ראשי  [C] המשך בקטגוריה[/dim]",
        choices=["m","M","c","C"],
        default="c"
    ).lower()
    if choice == "m":
        raise _BackToMenu()
    return True

def banner():
    console.print(Panel.fit(
        "[bold purple]CTF Toolkit PRO[/bold purple] [dim]by rainbowcamel[/dim]\n\n"
        "[cyan]Crypto[/cyan] · [cyan]Stego[/cyan] · [cyan]Binary[/cyan] · [cyan]Web[/cyan] · "
        "[cyan]Hash[/cyan] · [cyan]Forensics[/cyan] · [yellow]Auto-Solver[/yellow] · "
        "[blue]Journal[/blue] · [red]RSA[/red] · [cyan]Sniffer[/cyan] · "
        "[magenta]Plugins[/magenta] · [orange1]WAF[/orange1]",
        border_style="purple", padding=(1, 4)
    ))


def main():
    banner()

    MAIN_MENU_ITEMS = [
        ("1",  "🔐 Crypto",         "Caesar · XOR · Base64 · ROT13 · Vigenère · Morse..."),
        ("2",  "🖼  Stego",           "LSB · Metadata · Magic Bytes · Strings"),
        ("3",  "💾 Binary",           "Hexdump · Strings · Entropy · Embedded Files"),
        ("4",  "#️⃣  Hash",             "Identify · Wordlist · Brute-Force · Generate"),
        ("5",  "🌐 Web",              "Headers · SQLi · XSS · LFI · JWT · Robots"),
        ("6",  "🔬 Forensics",        "File Info · Carve · Timeline · URLs · Keys"),
        ("7",  "🤖 Auto-Solver",      "זיהוי ופתרון אוטומטי של כל קידוד"),
        ("8",  "📓 CTF Journal",      "יומן תחרויות + writeups + סטטיסטיקות"),
        ("9",  "🔑 RSA Cracker",      "פיצול n · Small-e · Wiener · פענוח מלא"),
        ("10", "📡 Network Sniffer",  "ניחור פקטות + ניתוח PCAP"),
        ("11", "🔌 Plugin System",    "טעינה, הרצה ויצירת plugins מותאמים"),
        ("12", "🛡  WAF Encoder",      "12+ טרנספורמציות לעקיפת WAF"),
        ("0",  "יציאה",               ""),
    ]

    handlers = {
        "7":  tui_autosolver,
        "8":  tui_journal,
        "9":  tui_rsa,
        "10": tui_sniffer,
        "11": tui_plugins,
        "12": tui_waf,
    }

    last_choice = "1"   # זוכר את הבחירה האחרונה

    while True:
        # ── הצג תפריט ראשי ──
        console.print()
        console.print(Rule("[bold purple]תפריט ראשי[/bold purple]", style="purple"))
        menu = Table(box=box.ROUNDED, border_style="purple",
                     show_header=False, padding=(0, 2))
        menu.add_column("", style="bold purple", width=5, justify="center")
        menu.add_column("", style="bold white",  width=25)
        menu.add_column("", style="dim")
        for key, label, desc in MAIN_MENU_ITEMS:
            menu.add_row(key, label, desc)
        console.print(menu)

        choice = Prompt.ask(
            "[purple]בחר[/purple]",
            choices=[str(i) for i in range(13)],
            default=last_choice
        )

        if choice == "0":
            console.print("\n[purple]Good luck! 🚩[/purple]\n")
            break

        last_choice = choice
        repeat = True

        while repeat:
            console.print()
            # ── הרץ את המודול בבטחה ──
            if choice in handlers:
                safe_run(handlers[choice])
            else:
                try:
                    import ctf_toolkit
                    base_map = {
                        "1": ctf_toolkit.tui_crypto,
                        "2": ctf_toolkit.tui_stego,
                        "3": ctf_toolkit.tui_binary,
                        "4": ctf_toolkit.tui_hash,
                        "5": ctf_toolkit.tui_web,
                        "6": ctf_toolkit.tui_forensics,
                    }
                    if choice in base_map:
                        safe_run(base_map[choice])
                    else:
                        warn(f"אפשרות {choice} לא נמצאה")
                except ImportError:
                    warn("ctf_toolkit.py לא נמצא — הפעל מאותה תיקייה")

            # ── ניווט אחרי הפעולה ──
            nav = menu_prompt()
            if nav == "exit":
                console.print("\n[purple]Good luck! 🚩[/purple]\n")
                return          # יציאה מוחלטת
            elif nav == "menu":
                repeat = False  # חזרה לתפריט ראשי
            elif nav == "repeat":
                repeat = True   # חזור על אותה פעולה


if __name__ == "__main__":
    main()
