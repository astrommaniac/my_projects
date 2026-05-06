# 📷 Photo Pipeline

**by rainbowcamel**

עיבוד אוטומטי של קבצי צילום — מיון, שינוי שם, שינוי גודל, ווטרמארק, מציאת כפולים וניתוח תיקיות.

---

## 📋 תוכן עניינים

- [התקנה](#התקנה)
- [הפעלה](#הפעלה)
- [תפריט ראשי](#תפריט-ראשי)
- [CLI — שורת פקודה](#cli--שורת-פקודה)
- [פירוט הפונקציות](#פירוט-הפונקציות)
- [מחלקת Pipeline](#מחלקת-pipeline)
- [פורמטים נתמכים](#פורמטים-נתמכים)

---

## התקנה

```bash
pip install rich pillow
```

| ספרייה | שימוש | חובה? |
|--------|--------|--------|
| `rich` | ממשק TUI צבעוני | ✅ חובה |
| `pillow` | עיבוד תמונות, ווטרמארק, resize | ✅ חובה |

---

## הפעלה

```bash
# TUI אינטראקטיבי
python3 photo_pipeline.py

# CLI ישיר
python3 photo_pipeline.py run    --input ./raw --output ./export
python3 photo_pipeline.py sort   --input ./photos --by date
python3 photo_pipeline.py resize --input ./photos --output ./small --max-side 1920
python3 photo_pipeline.py watermark --input ./photos --output ./wm --text "© dory"
python3 photo_pipeline.py rename --input ./photos --output ./renamed --pattern "{date}_{counter:04d}"
python3 photo_pipeline.py stats  --input ./photos
python3 photo_pipeline.py duplicates --input ./photos
```

---

## תפריט ראשי

```
┌────┬──────────────────────────┬────────────────────────────────────────┐
│ 1  │ 🗂 מיון קבצים            │ לפי תאריך / סוג / מצלמה               │
│ 2  │ ✏️  שינוי שם             │ תבניות מתקדמות עם EXIF                 │
│ 3  │ 🖼 שינוי גודל            │ resize + convert + quality              │
│ 4  │ 💧 ווטרמארק              │ הוספת טקסט על תמונות                  │
│ 5  │ 🔍 מציאת כפולים          │ MD5 duplicate detection                 │
│ 6  │ 📊 ניתוח תיקייה          │ סטטיסטיקות ומצלמות                    │
│ 7  │ ⚡ Pipeline מלא           │ שרשרת עיבוד בהגדרה אחת                │
│ 0  │ יציאה                    │                                        │
└────┴──────────────────────────┴────────────────────────────────────────┘
```

---

## CLI — שורת פקודה

### `run` — Pipeline מלא
```bash
python3 photo_pipeline.py run \
  --input ./raw \
  --output ./export \
  --sort date \
  --max-size 2048 \
  --watermark "© dory photo art" \
  --pattern "{date}_{counter:04d}" \
  --dry-run
```

### `sort` — מיון
```bash
python3 photo_pipeline.py sort --input ./photos --output ./sorted --by date
python3 photo_pipeline.py sort --input ./photos --output ./sorted --by type
python3 photo_pipeline.py sort --input ./photos --output ./sorted --by camera
```

### `resize` — שינוי גודל
```bash
python3 photo_pipeline.py resize --input ./photos --output ./small --max-side 1920
python3 photo_pipeline.py resize --input ./photos --output ./small --width 1280 --quality 90
python3 photo_pipeline.py resize --input ./photos --output ./small --max-side 800 --convert jpg
```

### `watermark` — ווטרמארק
```bash
python3 photo_pipeline.py watermark \
  --input ./photos \
  --output ./watermarked \
  --text "© dory photo art 2026" \
  --position bottom-right \
  --opacity 0.6
```

מיקומים אפשריים: `bottom-right`, `bottom-left`, `top-right`, `top-left`, `center`

### `rename` — שינוי שם
```bash
python3 photo_pipeline.py rename \
  --input ./photos \
  --output ./renamed \
  --pattern "{date}_{camera}_{counter:04d}"
```

**תבניות נתמכות:**

| תבנית | תיאור | דוגמה |
|--------|--------|--------|
| `{date}` | תאריך EXIF | `20260501` |
| `{datetime}` | תאריך ושעה | `20260501_213045` |
| `{year}` | שנה | `2026` |
| `{month}` | חודש | `05` |
| `{day}` | יום | `01` |
| `{counter}` | מספר סידורי | `1`, `2`, `3`... |
| `{counter:04d}` | מספר עם אפסים | `0001`, `0002`... |
| `{camera}` | דגם מצלמה (EXIF) | `Canon_EOS_R5` |
| `{original}` | שם מקורי | `IMG_4521` |

### `stats` — סטטיסטיקות
```bash
python3 photo_pipeline.py stats --input ./photos
```
פלט JSON עם: מספר קבצים, נפח, סוגי קבצים, מצלמות, MP ממוצע.

### `duplicates` — כפולים
```bash
python3 photo_pipeline.py duplicates --input ./photos
python3 photo_pipeline.py duplicates --input ./photos --delete  # מוחק כפולים!
```

---

## פירוט הפונקציות

### 📁 גילוי קבצים

#### `find_images(folder, recursive=True, extensions=None) → list[Path]`
מוצא קבצי תמונה בתיקייה. תומך ב-RAW ו-JPEG. `recursive=True` מחפש גם בתתי-תיקיות.

#### `get_image_info(path) → dict`
שולף מידע מקובץ תמונה:
- גודל בKB/MB, תאריך שינוי
- רוחב/גובה בפיקסלים
- EXIF: תאריך צילום, מצלמה, חשיפה, f/, ISO, focal length

---

### 🗂 מיון

#### `sort_by_date(files, output, dry_run=False) → dict`
ממיין לתיקיות `YYYY/MM/DD` לפי תאריך EXIF. אם אין EXIF — משתמש בתאריך שינוי הקובץ.
מטפל בקבצים כפולים אוטומטית (מוסיף גודל לשם).

#### `sort_by_type(files, output, dry_run=False) → dict`
ממיין ל: `RAW/`, `JPG/`, `PNG/`, `TIFF/`, `WEBP/`, `OTHER/`.

#### `sort_by_camera(files, output, dry_run=False) → dict`
ממיין לתיקיות לפי שם המצלמה מה-EXIF. תיקיה לכל מצלמה (למשל `Canon_EOS_R5/`).

כל פונקציות המיון תומכות ב-**dry_run** — מציג מה היה קורה בלי לשנות קבצים.

---

### ✏️ שינוי שם

#### `rename_files(files, pattern, output=None, start_counter=1, dry_run=False) → list[tuple]`
משנה שמות קבצים לפי תבנית. תומך ב-format specs של Python (כמו `{counter:04d}`).
מחזיר רשימת `(שם_ישן, שם_חדש)` לתצוגה/אישור לפני ביצוע.

---

### 🖼 שינוי גודל

#### `resize_images(files, output, width=None, height=None, max_side=None, quality=85, convert_to=None, dry_run=False) → dict`
מאפשר שלושה מצבים:
- **`max_side`** — מגביל את הצד הארוך (שומר יחס)
- **`width`** — רוחב קבוע (גובה מחושב אוטומטית)
- **`height`** — גובה קבוע (רוחב מחושב אוטומטית)

תומך בהמרת פורמט (למשל PNG → JPG) עם `convert_to`.
דולג אוטומטית על קבצי RAW.

---

### 💧 ווטרמארק

#### `add_watermark(files, text, output, position, opacity, font_size, dry_run) → dict`
מוסיף ווטרמארק טקסט על תמונות עם:
- **5 מיקומים** — bottom-right, bottom-left, top-right, top-left, center
- **שקיפות** — 0.0 (שקוף) עד 1.0 (אטום)
- **צל** — מוסיף צל אוטומטי לקריאות טובה יותר על כל רקע
- **גופן** — מחפש גופן מערכת, חוזר לברירת מחדל אם לא נמצא

---

### 🔍 מציאת כפולים

#### `find_duplicates(files) → dict[str, list[Path]]`
סורק קבצים ומחשב MD5 לכל אחד. מחזיר מילון שמפה hash → רשימת קבצים זהים.
עובד על גודל הקובץ בפועל — לא שם הקובץ.

---

### 📊 ניתוח

#### `analyze_folder(folder) → dict`
מנתח תיקייה ומחזיר:
- מספר קבצים ונפח כולל
- חלוקה לפי סוג קובץ
- חלוקה לפי חודש (12 חודשים אחרונים)
- Top 5 מצלמות מה-EXIF
- רזולוציה ממוצעת במגה-פיקסל

---

## מחלקת Pipeline

מאפשרת הגדרת שרשרת עיבוד בקוד:

```python
from photo_pipeline import Pipeline

p = Pipeline("./raw_photos", "./output")
p.add_sort("date")              # שלב 1: מיין לפי תאריך
p.add_resize(max_side=2048)     # שלב 2: שנה גודל
p.add_watermark("© dory")       # שלב 3: הוסף ווטרמארק
p.add_rename("{date}_{counter:04d}")  # שלב 4: שנה שם

# הרץ (dry_run=True לתצוגה מקדימה)
log = p.run(dry_run=False)
```

כל שלב שומר את התוצאות לתיקייה נפרדת (`step_1_sort/`, `step_2_resize/`...) כך שניתן לבדוק כל שלב בנפרד.

---

## פורמטים נתמכים

### RAW
`.cr2`, `.cr3` (Canon) · `.nef` (Nikon) · `.arw` (Sony) · `.orf` (Olympus) · `.rw2` (Panasonic) · `.dng` · `.raf` (Fujifilm) · `.pef` (Pentax) · `.srw` (Samsung)

### תמונות רגילות
`.jpg` / `.jpeg` · `.png` · `.tif` / `.tiff` · `.bmp` · `.webp`

> ⚠️ ווטרמארק ו-resize דורשים Pillow ולא עובדים על קבצי RAW ישירות.
> לעיבוד RAW מומלץ להמיר קודם ל-DNG/TIFF.
