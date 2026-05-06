# 🔐 CTF Toolkit PRO

**by rainbowcamel**

שדרוג ל-CTF Toolkit עם 6 מודולים מתקדמים: Auto-Solver, CTF Journal, RSA Cracker, Network Sniffer, Plugin System ו-WAF Encoder.

> ⚠️ **דרוש:** `ctf_toolkit.py` באותה תיקייה

---

## 📋 תוכן עניינים

- [התקנה](#התקנה)
- [הפעלה](#הפעלה)
- [תפריט ראשי](#תפריט-ראשי)
- [מודול 1 — Auto-Solver](#מודול-1--auto-solver)
- [מודול 2 — CTF Journal](#מודול-2--ctf-journal)
- [מודול 3 — RSA Cracker](#מודול-3--rsa-cracker)
- [מודול 4 — Network Sniffer](#מודול-4--network-sniffer)
- [מודול 5 — Plugin System](#מודול-5--plugin-system)
- [מודול 6 — WAF Encoder](#מודול-6--waf-encoder)

---

## התקנה

```bash
pip install rich requests pillow scapy sympy pycryptodome
```

| ספרייה | מודול | חובה? |
|--------|--------|--------|
| `rich` | הכל | ✅ חובה |
| `requests` | Auto-Solver, Sniffer | ✅ חובה |
| `scapy` | Network Sniffer | ⚡ לניחור |
| `pycryptodome` | RSA key generation | ⚡ לRSA demo |

---

## הפעלה

```bash
# חייב ctf_toolkit.py באותה תיקייה!
python3 ctf_pro.py
```

---

## תפריט ראשי

```
┌─────┬──────────────────────────┬──────────────────────────────────────────────────┐
│  1  │ 🔐 Crypto                │ ← מ-ctf_toolkit.py                                │
│  2  │ 🖼  Stego                 │ ← מ-ctf_toolkit.py                                │
│  3  │ 💾 Binary                 │ ← מ-ctf_toolkit.py                                │
│  4  │ #️⃣  Hash                  │ ← מ-ctf_toolkit.py                                │
│  5  │ 🌐 Web                    │ ← מ-ctf_toolkit.py                                │
│  6  │ 🔬 Forensics              │ ← מ-ctf_toolkit.py                                │
│  7  │ 🤖 Auto-Solver            │ זיהוי ופתרון אוטומטי של כל קידוד                 │
│  8  │ 📓 CTF Journal            │ יומן תחרויות + writeups + סטטיסטיקות             │
│  9  │ 🔑 RSA Cracker            │ פיצול n · Small-e · Wiener · פענוח מלא           │
│ 10  │ 📡 Network Sniffer        │ ניחור פקטות + ניתוח PCAP                         │
│ 11  │ 🔌 Plugin System          │ טעינה, הרצה ויצירת plugins מותאמים               │
│ 12  │ 🛡  WAF Encoder            │ 12+ טרנספורמציות לעקיפת WAF                     │
│  0  │ יציאה                    │                                                   │
└─────┴──────────────────────────┴──────────────────────────────────────────────────┘
```

### ניווט
אחרי כל פעולה מופיע תפריט ניווט:
```
  M   חזור לתפריט הראשי
  R   חזור על הפעולה שוב
  Q   יציאה מהתוכנה
```

---

## מודול 1 — Auto-Solver

### `AutoSolver.detect_and_solve(data) → list[dict]`

מנסה 12+ שיטות זיהוי אוטומטית ומחזיר רשימת תוצאות ממוינת לפי confidence:

| שיטה | תנאי זיהוי | confidence |
|------|------------|------------|
| Base64 | regex `[A-Za-z0-9+/]+=*` + len%4==0 | 0.9 |
| Base32 | regex `[A-Z2-7]+=*` | 0.85 |
| Hex | regex `[0-9a-fA-F]+` + len%2==0 | 0.85 |
| Binary | regex `[01]+` + len%8==0 | 0.9 |
| Morse | regex `[.\-/ ]+` | 0.95 |
| ROT13 | English score > threshold | 0.7 |
| Caesar | English frequency analysis | 0.5-0.8 |
| URL decode | `%` בנתונים | 0.8 |
| JWT | 2 נקודות + base64 header | 0.95 |
| XOR | hex + English score | 0.7 |
| Reversed | English score > 0.5 | 0.6 |
| Atbash | readable result | 0.65 |
| Flag Found | regex `CTF{...}` | 1.0 |

**שימוש:**
```
תפריט ← 7. Auto-Solver
→ הדבק את הנתונים (שורה ריקה לסיום)
← טבלה עם כל התוצאות ממוינות לפי confidence
```

---

## מודול 2 — CTF Journal

### מסד נתונים: `ctf_journal.db` (SQLite)

#### טבלאות
| טבלה | תיאור |
|------|--------|
| `competitions` | תחרויות: שם, תאריך, קבוצה |
| `challenges` | אתגרים: כותרת, קטגוריה, רמה, נקודות, flag, writeup |

#### פונקציות עיקריות

```
1. תחרויות — רשימה עם סטטיסטיקות (פתורים / נקודות)
2. הוסף תחרות חדשה
3. הוסף אתגר לתחרות (קטגוריה, רמה, נקודות)
4. סמן אתגר כפתור (flag + writeup + כלים + זמן)
5. סטטיסטיקות כלליות
6. ייצוא Writeup → Markdown
```

#### ייצוא Writeup
```markdown
# Network Scanner Challenge
**תחרות:** PicoCTF 2026
**קטגוריה:** Network | **רמה:** medium | **נקודות:** 250
**זמן:** 45 דקות | **Flag:** `CTF{...}`

## כלים ששימשו
Wireshark, Scapy, Python

## Writeup
...
```

---

## מודול 3 — RSA Cracker

### שיטות זמינות

#### `RSACracker.factor_small(n) → (p, q) | None`
מנסה פיצול n עד 1,000,000. מהיר לn קטן.

#### `RSACracker.factor_fermat(n) → (p, q) | None`
Fermat factoring — **יעיל כשp ו-q קרובים זה לזה** (n = p×q, p≈q).

#### `RSACracker.factor_online(n) → (p, q) | None`
שולח שאילתה ל-`factordb.com` API. דורש אינטרנט.

#### `RSACracker.decrypt(n, e, c, p=None, q=None) → str`
פענוח מלא:
1. אם p,q לא ידועים → מנסה factoring אוטומטי
2. מחשב `phi = (p-1)(q-1)`
3. `d = modinv(e, phi)`
4. `m = pow(c, d, n)`

#### `RSACracker.small_e_attack(c, e=3) → str | None`
כשe קטן (בדרך כלל e=3) וm^e < n — פשוט מחשב שורש e של c.

#### `RSACracker.wiener_attack(n, e) → int | None`
Wiener's continued fraction attack — **יעיל כשd קטן** (d < n^0.25).

### שימוש
```
תפריט ← 9. RSA Cracker
1. פענוח מלא (n,e,c)    ← מנסה factoring אוטומטי
2. פענוח עם p,q          ← p ו-q ידועים
3. Small e attack         ← כשe=3 ו-m קטן
4. Wiener attack          ← כשd קטן
5. ייצור מפתחות (demo)   ← דורש pycryptodome
```

---

## מודול 4 — Network Sniffer

### ניחור חי

#### `Sniffer.sniff_and_display(interface, count, filter_str)`
לוכד פקטות TCP/UDP/DNS ומציג בטבלה חיה:
- מקור/יעד IP, פרוטוקול, ports
- DNS queries בזמן אמת
- Raw data מ-TCP (80 תווים ראשונים)
- שמירה ל-PCAP לאחר סיום

```bash
# BPF filters:
tcp port 80          # HTTP בלבד
udp                  # UDP בלבד
host 192.168.1.1     # IP ספציפי
port 443             # HTTPS
```

### ניתוח PCAP

#### `Sniffer.analyze_pcap(path)`
מנתח קובץ PCAP קיים:
- סטטיסטיקות פרוטוקולים (TCP/UDP/DNS)
- Top 10 כתובות IP לפי תעבורה
- **ציד credentials** — מחפש `password=`, `Authorization: Basic` ב-plaintext

---

## מודול 5 — Plugin System

### תיקיית Plugins: `ctf_plugins/`

#### יצירת Plugin חדש

תבנית `ctf_plugins/my_tool.py`:
```python
PLUGIN_NAME     = "My Tool"
PLUGIN_VERSION  = "1.0"
PLUGIN_CATEGORY = "crypto"    # crypto/stego/web/binary/misc
PLUGIN_AUTHOR   = "rainbowcamel"
PLUGIN_DESC     = "תיאור קצר"

def run(args: dict) -> str:
    text = args.get("input", "")
    # ← הלוגיקה שלך כאן
    return f"תוצאה: {text[::-1]}"

def tui(console_ref):          # אופציונלי — ממשק מותאם
    from rich.prompt import Prompt
    text = Prompt.ask("קלט")
    console_ref.print(run({"input": text}))
```

#### פקודות התפריט
```
1. הצג plugins מותקנים    ← שם, גרסה, קטגוריה, מחבר
2. הרץ plugin             ← ממשק גנרי או TUI מותאם
3. צור plugin חדש         ← wizard יוצר קובץ template
4. פתח תיקיית plugins     ← הצג נתיב מלא
```

---

## מודול 6 — WAF Encoder

### `PayloadEncoder.generate_all(payload) → dict`

12+ טרנספורמציות לעקיפת WAF:

| קטגוריה | שיטה | דוגמה (input: `<script>`) |
|----------|------|--------------------------|
| HTML | entities (full) | `&#60;&#115;&#99;...` |
| HTML | hex entities | `&#x3c;&#x73;&#x63;...` |
| URL | full encode | `%3Cscript%3E` |
| URL | double encode | `%253Cscript%253E` |
| URL | unicode | `%u003Cscript%u003E` |
| JavaScript | `\uXXXX` | `\u003c\u0073\u0063...` |
| JavaScript | `\xXX` | `\x3c\x73\x63...` |
| JavaScript | eval+atob | `eval(atob("PHNjcmlwdD4="))` |
| SQL | hex | `0x3c7363726970743e` |
| SQL | CHAR() | `CHAR(60,115,99,...)` |
| SQL | comment bypass | `</**/>script</**/>` |
| Case | mixed | `<ScRiPt>`, `<sCrIpT>` (×20) |
| Whitespace | replacements | `<script%09>`, `<script/**/>` |
| General | double URL | `%2525...` |

### שימוש מהיר
```
תפריט ← 12. WAF Encoder
→ הכנס payload: <script>alert('XSS')</script>
← כל 12 הטרנספורמציות בטבלה
← אפשרות שמירה לקובץ .txt
```
