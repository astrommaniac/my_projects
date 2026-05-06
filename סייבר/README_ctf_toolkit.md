# 🔐 CTF Toolkit

**by rainbowcamel**

חבילת כלים מקצועית לתחרויות Capture The Flag — קריפטו, Steganography, ניתוח בינארי, Web exploitation, Hash cracking ו-Forensics. TUI אינטראקטיבי + CLI מלא.

---

## 📋 תוכן עניינים

- [התקנה](#התקנה)
- [הפעלה](#הפעלה)
- [תפריט ראשי](#תפריט-ראשי)
- [CLI — שורת פקודה](#cli--שורת-פקודה)
- [פירוט המודולים](#פירוט-המודולים)
- [מחלקות](#מחלקות)

---

## התקנה

```bash
pip install rich requests pillow
```

| ספרייה | שימוש | חובה? |
|--------|--------|--------|
| `rich` | ממשק TUI צבעוני | ✅ חובה |
| `requests` | CVE lookup, Web analysis | ✅ חובה |
| `pillow` | LSB Steganography | ✅ חובה |

---

## הפעלה

```bash
# TUI אינטראקטיבי
python3 ctf_toolkit.py

# CLI ישיר
python3 ctf_toolkit.py crypto --mode caesar --text "Khoor" --shift 3 --decode
python3 ctf_toolkit.py crypto --mode xor --file cipher.bin --bruteforce
python3 ctf_toolkit.py crypto --mode auto --text "aGVsbG8="
python3 ctf_toolkit.py hash --generate "password"
python3 ctf_toolkit.py hash --target-hash 5f4dcc3b... --common
python3 ctf_toolkit.py stego --image photo.png --extract
python3 ctf_toolkit.py binary --file prog.bin --flags
python3 ctf_toolkit.py web --sqli
python3 ctf_toolkit.py forensics --file suspicious.pdf
```

---

## תפריט ראשי

```
┌────┬──────────────────────────┬────────────────────────────────────────────────┐
│ 1  │ 🔐 Crypto                │ Caesar · XOR · Base64 · ROT13 · Vigenère · Morse│
│ 2  │ 🖼  Stego                 │ LSB · Metadata · Magic Bytes · Strings          │
│ 3  │ 💾 Binary                 │ Hexdump · Strings · Entropy · Embedded Files   │
│ 4  │ #️⃣  Hash                  │ Identify · Wordlist · Brute-Force · Generate    │
│ 5  │ 🌐 Web                    │ Headers · SQLi · XSS · LFI · JWT · Robots      │
│ 6  │ 🔬 Forensics              │ File Info · Carve · Timeline · URLs · Keys     │
└────┴──────────────────────────┴────────────────────────────────────────────────┘
```

---

## CLI — שורת פקודה

### `crypto` — הצפנה ופענוח

```bash
# Caesar
python3 ctf_toolkit.py crypto --mode caesar --text "Khoor Zruog" --shift 3 --decode
# → Hello World

# Caesar brute-force
python3 ctf_toolkit.py crypto --mode caesar --text "Khoor" --bruteforce

# XOR single-byte brute-force
python3 ctf_toolkit.py crypto --mode xor --file cipher.bin --bruteforce

# XOR עם מפתח
python3 ctf_toolkit.py crypto --mode xor --text "Hello" --key 0x41

# Base64
python3 ctf_toolkit.py crypto --mode base64 --text "aGVsbG8=" --decode

# Auto-detect
python3 ctf_toolkit.py crypto --mode auto --text "SGVsbG8gV29ybGQ="

# Morse
python3 ctf_toolkit.py crypto --mode morse --text "... --- ..." --decode

# Vigenère
python3 ctf_toolkit.py crypto --mode vigenere --text "Rijvs" --key "key" --decode

# Hex
python3 ctf_toolkit.py crypto --mode hex --text "48656c6c6f" --decode

# Binary
python3 ctf_toolkit.py crypto --mode binary --text "01001000 01100101" --decode

# URL
python3 ctf_toolkit.py crypto --mode url --text "Hello%20World" --decode
```

### `hash` — Hash Cracking

```bash
# זיהוי אלגוריתם + פענוח מול wordlist
python3 ctf_toolkit.py hash --target-hash 5f4dcc3b5aa765d61d8327de --common

# Wordlist crack
python3 ctf_toolkit.py hash --target-hash <hash> --crack rockyou.txt --algo md5

# Brute-force
python3 ctf_toolkit.py hash --target-hash <hash> --bruteforce --maxlen 5

# יצירת hash
python3 ctf_toolkit.py hash --generate "password"
```

### `stego` — Steganography

```bash
# חילוץ הודעה נסתרת
python3 ctf_toolkit.py stego --image photo.png --extract

# הסתרת הודעה
python3 ctf_toolkit.py stego --image photo.png --hide "flag{secret}" --output hidden.png

# Metadata
python3 ctf_toolkit.py stego --image photo.png --meta

# Strings
python3 ctf_toolkit.py stego --image photo.png --strings
```

### `binary` — ניתוח בינארי

```bash
python3 ctf_toolkit.py binary --file prog.bin --hexdump
python3 ctf_toolkit.py binary --file prog.bin --strings
python3 ctf_toolkit.py binary --file prog.bin --flags        # חיפוש CTF{}
python3 ctf_toolkit.py binary --file prog.bin --entropy      # מוצפן?
python3 ctf_toolkit.py binary --file prog.bin --embedded     # קבצים מוטמעים
python3 ctf_toolkit.py binary --file prog.bin --info         # ארכיטקטורה
```

### `web` — Web Exploitation

```bash
python3 ctf_toolkit.py web --sqli                          # SQLi payloads
python3 ctf_toolkit.py web --xss                           # XSS payloads
python3 ctf_toolkit.py web --lfi                           # LFI payloads
python3 ctf_toolkit.py web --url http://target --headers   # ניתוח headers
python3 ctf_toolkit.py web --url http://target --robots    # robots.txt
python3 ctf_toolkit.py web --jwt "eyJ..."                  # פענוח JWT
python3 ctf_toolkit.py web --wordlist "admin"              # יצירת wordlist
```

### `forensics` — ניתוח קבצים

```bash
python3 ctf_toolkit.py forensics --file suspicious.pdf
python3 ctf_toolkit.py forensics --file dump.bin --carve  # חילוץ קבצים
python3 ctf_toolkit.py forensics --file log.txt --urls    # חיפוש URLs
```

---

## פירוט המודולים

### 🔐 Crypto

#### Caesar / ROT13
- **encode/decode** — הזזה לפי shift
- **bruteforce** — ניסיון כל 25 המשמרות עם ניקוד English frequency

#### XOR
- **encode/decode** — עם מפתח hex (0x41)
- **bruteforce** — ניסיון כל 255 מפתחות חד-בייטיים, מדרג לפי readability

#### Base64 / Base32 / Base16
- encode ו-decode, auto-padding

#### Vigenère
- encode/decode עם מפתח אלפביתי

#### Atbash
- צופן מראה — A↔Z, B↔Y

#### Morse
- encode/decode מלא כולל מספרים וסימנים

#### Hex / Binary / URL
- encode ו-decode דו-כיווני

#### Enigma M3
- מימוש מלא של מכונת Enigma WWII
- 8 rotors (I–VIII), 2 reflectors (UKW-B/C)
- Plugboard, Ring settings, Initial positions
- Brute-force על 17,576 מיקומי התחלה עם crib

#### Auto-detect
- ניסיון אוטומטי: Base64/32/16, ROT13, Caesar brute

---

### 🖼 Steganography

#### LSB Extract/Hide
- מחלץ/מסתיר הודעות בbiטים הנמוכים של פיקסלי RGB
- דורש Pillow

#### Metadata
- שולף EXIF: תאריך, מצלמה, GPS, הגדרות חשיפה

#### Magic Bytes
- מזהה סוג קובץ אמיתי (ללא תלות בסיומת):
  JPEG, PNG, GIF, ZIP, PDF, ELF, PE, WAV, MP3, SQLite ועוד

#### Strings
- מחלץ מחרוזות ASCII קריאות עם אורך מינימלי

---

### 💾 Binary Analysis

#### Hexdump
- תצוגה hex מעוצבת עם ASCII בצד

#### Strings
- מחלץ מחרוזות ASCII מקבצים בינאריים

#### Find Flags
- מחפש דפוסים: `CTF{...}`, `flag{...}`, `HTB{...}`, `picoCTF{...}`

#### Entropy
- מחשב Shannon entropy (0-8):
  - \>7.5 = כנראה מוצפן/דחוס
  - 6-7.5 = ייתכן שחלק מוצפן
  - <6 = קובץ רגיל

#### Embedded Files
- מחפש קבצים מוטמעים לפי magic bytes
- תומך: JPEG, PNG, ZIP, PDF, ELF, GIF

#### Architecture Detection
- מנתח ELF/PE headers: 32/64-bit, endianness, ארכיטקטורה

#### Byte Patching
- מחליף בתים ספציפיים בקובץ בינארי לפי offset

---

### #️⃣ Hash Cracking

#### Algorithm Identification
- זיהוי לפי אורך: MD5(32), SHA1(40), SHA256(64), SHA512(128)
- זיהוי prefix: bcrypt ($2b$), sha512crypt ($6$)

#### Wordlist Crack
- מריץ מול קובץ מילים (rockyou.txt וכו')
- תומך בכל אלגוריתם דרך `hashlib`

#### Common Passwords
- בדיקת 40+ סיסמאות נפוצות עם וריאציות

#### Brute-Force
- ניסיון כל הצירופים עד אורך מקסימלי
- תומך ב: digits, lowercase, lower+digits, all

#### Hash Generation
- מייצר MD5/SHA1/SHA224/SHA256/SHA384/SHA512 לטקסט

---

### 🌐 Web Exploitation

#### Headers Analysis
- בודק headers אבטחה: CSP, X-Frame-Options, HSTS, X-XSS-Protection
- מדווח על headers חסרים

#### Payload Lists
- **SQLi**: 14 payloads כולל UNION, sleep, drop
- **XSS**: 10 payloads כולל `<script>`, onerror, SVG, SSTI
- **LFI**: 8 payloads כולל path traversal, php://filter
- **CMD Injection**: 10 payloads כולל `;`, `|`, `` ` ``, `$(...)`

#### robots.txt / sitemap
- בודק: `/robots.txt`, `/.git/HEAD`, `/.env`, `/admin`, `/phpmyadmin`

#### JWT Decode
- מפענח header + payload ללא אימות חתימה

#### Wordlist Generator
- מייצר וריאציות מבוססות מילה: capital, numbers, separators

---

### 🔬 Forensics

#### File Info
- גודל, סוג (magic bytes), MD5, SHA256, entropy, strings count, flags, embedded files

#### String Extraction
- מחלץ כל המחרוזות ASCII מקובץ עם אורך מינימלי

#### File Carving
- מחלץ קבצים מוטמעים לפי magic bytes לתיקיית `carved/`

#### Timeline
- מציג זמני יצירה, שינוי וגישה לקובץ

#### URL/Email/IP Finder
- regex search על כל הנתונים הבינאריים

#### Key/Certificate Finder
- מחפש RSA keys, certificates ו-base64 keys
