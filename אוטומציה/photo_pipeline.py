#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║           Photo Pipeline 📷 — by rainbowcamel               ║
║     עיבוד אוטומטי של קבצי צילום                             ║
║  מיון · המרה · ווטרמארק · עריכה · ייצוא · ענן              ║
╚══════════════════════════════════════════════════════════════╝

Requirements:
    pip install rich pillow

Usage:
    python3 photo_pipeline.py                    # TUI
    python3 photo_pipeline.py run --input ./raw --output ./export
    python3 photo_pipeline.py watermark --input ./photos --text "© dory"
    python3 photo_pipeline.py sort --input ./photos --by date
    python3 photo_pipeline.py resize --input ./photos --width 1920
    python3 photo_pipeline.py rename --input ./photos --pattern "{date}_{counter}"
    python3 photo_pipeline.py stats --input ./photos
"""

import os, sys, re, json, shutil, hashlib, argparse
from pathlib import Path
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.rule import Rule
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TaskProgressColumn
from rich import box

console = Console()

RAW_EXTENSIONS  = {".cr2",".cr3",".nef",".arw",".orf",".rw2",".dng",".raf",".pef",".srw"}
IMG_EXTENSIONS  = {".jpg",".jpeg",".png",".tif",".tiff",".bmp",".webp"}
ALL_EXTENSIONS  = RAW_EXTENSIONS | IMG_EXTENSIONS

def ok(m):   console.print(f"[bold green]✓[/bold green] {m}")
def err(m):  console.print(f"[bold red]✗[/bold red] {m}")
def info(m): console.print(f"[bold cyan]→[/bold cyan] {m}")
def warn(m): console.print(f"[bold yellow]⚠[/bold yellow] {m}")


# ══════════════════════════════════════════════════════
#  FILE DISCOVERY
# ══════════════════════════════════════════════════════

def find_images(folder: str, recursive: bool = True,
                extensions: set = None) -> list[Path]:
    """מוצא קבצי תמונה בתיקייה."""
    folder_path = Path(folder)
    if not folder_path.exists():
        err(f"תיקייה לא נמצאה: {folder}"); return []

    exts = extensions or ALL_EXTENSIONS
    if recursive:
        files = [f for f in folder_path.rglob("*") if f.suffix.lower() in exts]
    else:
        files = [f for f in folder_path.iterdir() if f.suffix.lower() in exts]
    return sorted(files)


def get_image_info(path: Path) -> dict:
    """שולף מידע מקובץ תמונה."""
    stat = path.stat()
    info_d = {
        "path":      str(path),
        "name":      path.name,
        "stem":      path.stem,
        "suffix":    path.suffix.lower(),
        "size_kb":   round(stat.st_size / 1024, 1),
        "size_mb":   round(stat.st_size / 1024 / 1024, 2),
        "modified":  datetime.fromtimestamp(stat.st_mtime),
        "is_raw":    path.suffix.lower() in RAW_EXTENSIONS,
        "width":     0,
        "height":    0,
        "exif":      {},
    }

    try:
        from PIL import Image, ExifTags
        with Image.open(path) as img:
            info_d["width"]  = img.width
            info_d["height"] = img.height
            info_d["mode"]   = img.mode
            # EXIF
            exif_raw = img._getexif()
            if exif_raw:
                for tag_id, val in exif_raw.items():
                    tag = ExifTags.TAGS.get(tag_id, tag_id)
                    if tag in ("DateTimeOriginal","Make","Model","ExposureTime",
                                "FNumber","ISOSpeedRatings","FocalLength","LensModel"):
                        info_d["exif"][tag] = str(val)
                # Parse date from EXIF
                dt_str = info_d["exif"].get("DateTimeOriginal","")
                if dt_str:
                    try:
                        info_d["exif_date"] = datetime.strptime(dt_str, "%Y:%m:%d %H:%M:%S")
                    except: pass
    except Exception:
        pass

    return info_d


# ══════════════════════════════════════════════════════
#  SORTING
# ══════════════════════════════════════════════════════

def sort_by_date(files: list[Path], output: str, dry_run: bool = False) -> dict:
    """ממיין קבצים לתיקיות לפי תאריך (YYYY/MM/DD)."""
    out_path = Path(output)
    moved = errors = 0

    with Progress(SpinnerColumn(), TextColumn("{task.description}"),
                  BarColumn(), TaskProgressColumn(), console=console) as progress:
        task = progress.add_task("ממיין לפי תאריך...", total=len(files))

        for f in files:
            info_d = get_image_info(f)
            dt = info_d.get("exif_date") or info_d["modified"]
            dest_dir = out_path / str(dt.year) / f"{dt.month:02d}" / f"{dt.day:02d}"

            if not dry_run:
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / f.name
                # Handle duplicates
                if dest.exists():
                    dest = dest_dir / f"{f.stem}_{f.stat().st_size}{f.suffix}"
                try:
                    shutil.copy2(f, dest)
                    moved += 1
                except Exception as e:
                    errors += 1
            else:
                moved += 1

            progress.advance(task)

    return {"moved": moved, "errors": errors, "dry_run": dry_run}


def sort_by_type(files: list[Path], output: str, dry_run: bool = False) -> dict:
    """ממיין קבצים לתיקיות לפי סוג (RAW/JPG/PNG...)."""
    out_path = Path(output)
    moved = errors = 0

    TYPE_FOLDERS = {
        ".cr2":"RAW",".cr3":"RAW",".nef":"RAW",".arw":"RAW",
        ".orf":"RAW",".rw2":"RAW",".dng":"RAW",".raf":"RAW",
        ".jpg":"JPG",".jpeg":"JPG",".png":"PNG",
        ".tif":"TIFF",".tiff":"TIFF",".webp":"WEBP",
    }

    with Progress(SpinnerColumn(), TextColumn("{task.description}"),
                  BarColumn(), TaskProgressColumn(), console=console) as progress:
        task = progress.add_task("ממיין לפי סוג...", total=len(files))
        for f in files:
            folder_name = TYPE_FOLDERS.get(f.suffix.lower(), "OTHER")
            dest_dir    = out_path / folder_name
            if not dry_run:
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / f.name
                if dest.exists():
                    dest = dest_dir / f"{f.stem}_{f.stat().st_size}{f.suffix}"
                try:
                    shutil.copy2(f, dest)
                    moved += 1
                except Exception as e:
                    errors += 1
            else:
                moved += 1
            progress.advance(task)

    return {"moved": moved, "errors": errors}


def sort_by_camera(files: list[Path], output: str, dry_run: bool = False) -> dict:
    """ממיין לפי מצלמה (מתוך EXIF)."""
    out_path = Path(output)
    moved = errors = 0

    with Progress(SpinnerColumn(), TextColumn("{task.description}"),
                  BarColumn(), TaskProgressColumn(), console=console) as progress:
        task = progress.add_task("ממיין לפי מצלמה...", total=len(files))
        for f in files:
            info_d = get_image_info(f)
            make  = info_d["exif"].get("Make", "Unknown").strip()
            model = info_d["exif"].get("Model", "Unknown").strip()
            camera_name = f"{make}_{model}".replace(" ","_").replace("/","_")[:30] or "Unknown"
            dest_dir = out_path / camera_name
            if not dry_run:
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / f.name
                try:
                    shutil.copy2(f, dest)
                    moved += 1
                except: errors += 1
            else:
                moved += 1
            progress.advance(task)

    return {"moved": moved, "errors": errors}


# ══════════════════════════════════════════════════════
#  RENAME
# ══════════════════════════════════════════════════════

def rename_files(files: list[Path], pattern: str, output: str = None,
                 start_counter: int = 1, dry_run: bool = False) -> list[tuple]:
    """
    שינוי שם קבצים לפי תבנית.
    תבניות נתמכות: {date}, {datetime}, {counter}, {camera}, {original}, {year}, {month}, {day}
    דוגמה: "{date}_{camera}_{counter:04d}"
    """
    results = []
    counter = start_counter

    for f in files:
        info_d = get_image_info(f)
        dt = info_d.get("exif_date") or info_d["modified"]

        replacements = {
            "date":     dt.strftime("%Y%m%d"),
            "datetime": dt.strftime("%Y%m%d_%H%M%S"),
            "year":     dt.strftime("%Y"),
            "month":    dt.strftime("%m"),
            "day":      dt.strftime("%d"),
            "counter":  counter,
            "camera":   (info_d["exif"].get("Model","Unknown")
                         .replace(" ","_").replace("/","_")[:15]),
            "original": f.stem,
        }

        try:
            # Support format specs like {counter:04d}
            new_stem = pattern.format(**replacements)
        except (KeyError, ValueError) as e:
            warn(f"תבנית לא תקינה: {e}"); continue

        new_name = f"{new_stem}{f.suffix.lower()}"
        dest_dir = Path(output) if output else f.parent
        dest     = dest_dir / new_name

        if not dry_run:
            dest_dir.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copy2(f, dest)
            except Exception as e:
                err(f"{f.name}: {e}"); continue

        results.append((f.name, new_name))
        counter += 1

    return results


# ══════════════════════════════════════════════════════
#  WATERMARK
# ══════════════════════════════════════════════════════

def add_watermark(files: list[Path], text: str, output: str,
                  position: str = "bottom-right",
                  opacity: float = 0.6,
                  font_size: int = 36,
                  dry_run: bool = False) -> dict:
    """מוסיף ווטרמארק טקסט לתמונות."""
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        err("pip install pillow"); return {}

    out_path = Path(output)
    done = errors = 0

    POSITIONS = {
        "bottom-right": lambda w, h, tw, th: (w - tw - 20, h - th - 20),
        "bottom-left":  lambda w, h, tw, th: (20, h - th - 20),
        "top-right":    lambda w, h, tw, th: (w - tw - 20, 20),
        "top-left":     lambda w, h, tw, th: (20, 20),
        "center":       lambda w, h, tw, th: ((w - tw) // 2, (h - th) // 2),
    }
    pos_func = POSITIONS.get(position, POSITIONS["bottom-right"])

    with Progress(SpinnerColumn(), TextColumn("{task.description}"),
                  BarColumn(), TaskProgressColumn(), console=console) as progress:
        task = progress.add_task("מוסיף ווטרמארק...", total=len(files))

        for f in files:
            if f.suffix.lower() not in IMG_EXTENSIONS:
                warn(f"דילוג על {f.name} (RAW לא נתמך לווטרמארק)")
                progress.advance(task); continue

            if dry_run:
                done += 1; progress.advance(task); continue

            try:
                with Image.open(f).convert("RGBA") as img:
                    overlay = Image.new("RGBA", img.size, (0,0,0,0))
                    draw    = ImageDraw.Draw(overlay)

                    # Try to load font, fall back to default
                    font = None
                    for font_path in ["/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
                                      "/System/Library/Fonts/Helvetica.ttc",
                                      "C:/Windows/Fonts/arial.ttf"]:
                        try:
                            from PIL import ImageFont
                            font = ImageFont.truetype(font_path, font_size)
                            break
                        except: pass
                    if font is None:
                        from PIL import ImageFont
                        font = ImageFont.load_default()

                    bbox = draw.textbbox((0,0), text, font=font)
                    tw, th = bbox[2]-bbox[0], bbox[3]-bbox[1]
                    x, y   = pos_func(img.width, img.height, tw, th)

                    # Shadow
                    alpha = int(255 * opacity)
                    draw.text((x+2, y+2), text, font=font, fill=(0,0,0,alpha//2))
                    draw.text((x, y),     text, font=font, fill=(255,255,255,alpha))

                    composited = Image.alpha_composite(img, overlay)
                    out_path.mkdir(parents=True, exist_ok=True)
                    dest = out_path / f.name
                    composited.convert("RGB").save(dest, quality=95)
                    done += 1
            except Exception as e:
                err(f"{f.name}: {e}"); errors += 1

            progress.advance(task)

    return {"done": done, "errors": errors}


# ══════════════════════════════════════════════════════
#  RESIZE & CONVERT
# ══════════════════════════════════════════════════════

def resize_images(files: list[Path], output: str,
                  width: int = None, height: int = None,
                  max_side: int = None, quality: int = 85,
                  convert_to: str = None,
                  dry_run: bool = False) -> dict:
    """שינוי גודל תמונות עם שמירת יחס."""
    try:
        from PIL import Image
    except ImportError:
        err("pip install pillow"); return {}

    out_path = Path(output)
    done = errors = skipped = 0

    with Progress(SpinnerColumn(), TextColumn("{task.description}"),
                  BarColumn(), TaskProgressColumn(), console=console) as progress:
        task = progress.add_task("משנה גודל...", total=len(files))

        for f in files:
            if f.suffix.lower() in RAW_EXTENSIONS:
                warn(f"דילוג על {f.name} (RAW)"); skipped += 1
                progress.advance(task); continue

            if dry_run:
                done += 1; progress.advance(task); continue

            try:
                with Image.open(f) as img:
                    orig_w, orig_h = img.width, img.height

                    if max_side:
                        ratio = max_side / max(orig_w, orig_h)
                        new_w = int(orig_w * ratio)
                        new_h = int(orig_h * ratio)
                    elif width and height:
                        new_w, new_h = width, height
                    elif width:
                        ratio = width / orig_w
                        new_w, new_h = width, int(orig_h * ratio)
                    elif height:
                        ratio = height / orig_h
                        new_w, new_h = int(orig_w * ratio), height
                    else:
                        warn(f"לא הוגדר גודל — דילוג על {f.name}"); continue

                    resized = img.resize((new_w, new_h), Image.LANCZOS)
                    out_path.mkdir(parents=True, exist_ok=True)

                    out_ext  = f".{convert_to.lower()}" if convert_to else f.suffix.lower()
                    out_ext  = out_ext.replace(".jpg", ".jpg")
                    dest     = out_path / (f.stem + out_ext)

                    save_kwargs = {"quality": quality} if out_ext in (".jpg",".jpeg") else {}
                    resized.convert("RGB").save(dest, **save_kwargs)
                    done += 1
            except Exception as e:
                err(f"{f.name}: {e}"); errors += 1

            progress.advance(task)

    return {"done": done, "errors": errors, "skipped": skipped}


# ══════════════════════════════════════════════════════
#  DUPLICATE FINDER
# ══════════════════════════════════════════════════════

def find_duplicates(files: list[Path]) -> dict[str, list[Path]]:
    """מוצא קבצים כפולים לפי MD5."""
    hashes: dict[str, list[Path]] = {}

    with Progress(SpinnerColumn(), TextColumn("{task.description}"),
                  BarColumn(), TaskProgressColumn(), console=console) as progress:
        task = progress.add_task("מחפש כפולים...", total=len(files))
        for f in files:
            try:
                md5 = hashlib.md5(f.read_bytes()).hexdigest()
                hashes.setdefault(md5, []).append(f)
            except Exception:
                pass
            progress.advance(task)

    return {h: paths for h, paths in hashes.items() if len(paths) > 1}


# ══════════════════════════════════════════════════════
#  STATS
# ══════════════════════════════════════════════════════

def analyze_folder(folder: str) -> dict:
    """ניתוח תיקיית תמונות."""
    files  = find_images(folder)
    if not files:
        return {}

    total_size = sum(f.stat().st_size for f in files)
    by_ext: dict[str, int] = {}
    by_month: dict[str, int] = {}
    cameras: dict[str, int] = {}
    total_px = 0
    count_with_exif = 0

    for f in files:
        ext = f.suffix.lower()
        by_ext[ext] = by_ext.get(ext, 0) + 1
        info_d = get_image_info(f)
        dt = info_d.get("exif_date") or info_d["modified"]
        month_key = dt.strftime("%Y-%m")
        by_month[month_key] = by_month.get(month_key, 0) + 1
        cam = info_d["exif"].get("Model", "")
        if cam:
            cameras[cam] = cameras.get(cam, 0) + 1
            count_with_exif += 1
        if info_d["width"] and info_d["height"]:
            total_px += info_d["width"] * info_d["height"]

    return {
        "total_files":   len(files),
        "total_size_gb": round(total_size / 1024**3, 2),
        "by_extension":  dict(sorted(by_ext.items(), key=lambda x: -x[1])),
        "by_month":      dict(sorted(by_month.items())[-12:]),
        "cameras":       dict(sorted(cameras.items(), key=lambda x: -x[1])[:5]),
        "avg_mpx":       round(total_px / max(count_with_exif, 1) / 1_000_000, 1),
    }


# ══════════════════════════════════════════════════════
#  PIPELINE — הרצת כל השלבים
# ══════════════════════════════════════════════════════

class Pipeline:
    """שרשרת עיבוד מלאה עם שלבים מוגדרים."""

    def __init__(self, input_folder: str, output_folder: str):
        self.input  = Path(input_folder)
        self.output = Path(output_folder)
        self.steps  = []
        self.log    = []

    def add_sort(self, by: str = "date"):
        self.steps.append(("sort", {"by": by})); return self

    def add_resize(self, max_side: int = 2048, quality: int = 85):
        self.steps.append(("resize", {"max_side": max_side, "quality": quality})); return self

    def add_watermark(self, text: str, position: str = "bottom-right", opacity: float = 0.5):
        self.steps.append(("watermark", {"text": text, "position": position, "opacity": opacity})); return self

    def add_rename(self, pattern: str = "{date}_{counter:04d}"):
        self.steps.append(("rename", {"pattern": pattern})); return self

    def run(self, dry_run: bool = False):
        files = find_images(str(self.input))
        info(f"נמצאו {len(files)} קבצים ב-{self.input}")

        current_output = self.output / "step_0_input"
        if not dry_run:
            current_output.mkdir(parents=True, exist_ok=True)
            for f in files:
                shutil.copy2(f, current_output / f.name)
            current_files = find_images(str(current_output))
        else:
            current_files = files

        for i, (step_name, params) in enumerate(self.steps, 1):
            step_output = self.output / f"step_{i}_{step_name}"
            info(f"שלב {i}/{len(self.steps)}: [bold]{step_name}[/bold]")

            if step_name == "sort":
                result = sort_by_date(current_files, str(step_output), dry_run) \
                         if params["by"] == "date" else \
                         sort_by_type(current_files, str(step_output), dry_run)
                self.log.append(f"sort({params['by']}): {result}")

            elif step_name == "resize":
                result = resize_images(current_files, str(step_output),
                                       max_side=params["max_side"],
                                       quality=params["quality"],
                                       dry_run=dry_run)
                self.log.append(f"resize: {result}")

            elif step_name == "watermark":
                result = add_watermark(current_files, params["text"],
                                       str(step_output),
                                       params["position"],
                                       params["opacity"],
                                       dry_run=dry_run)
                self.log.append(f"watermark: {result}")

            elif step_name == "rename":
                result = rename_files(current_files, params["pattern"],
                                      str(step_output), dry_run=dry_run)
                self.log.append(f"rename: {len(result)} קבצים")

            if not dry_run:
                current_files = find_images(str(step_output))

        ok(f"Pipeline הושלם! {'(dry run)' if dry_run else ''}")
        return self.log


# ══════════════════════════════════════════════════════
#  TUI
# ══════════════════════════════════════════════════════

def banner():
    console.print(Panel.fit(
        "[bold purple]Photo Pipeline 📷[/bold purple] [dim]by rainbowcamel[/dim]\n\n"
        "[cyan]מיון[/cyan] · [cyan]שינוי גודל[/cyan] · [cyan]ווטרמארק[/cyan] · "
        "[cyan]שינוי שם[/cyan] · [cyan]כפולים[/cyan] · [cyan]ניתוח[/cyan] · [cyan]Pipeline[/cyan]",
        border_style="purple", padding=(1,4)
    ))


def tui_main():
    banner()
    while True:
        console.print()
        console.print(Rule("[bold purple]תפריט ראשי[/bold purple]", style="purple"))
        menu = Table(box=box.ROUNDED, border_style="purple",
                     show_header=False, padding=(0,2))
        menu.add_column("", style="bold purple", width=4, justify="center")
        menu.add_column("", style="bold white",  width=26)
        menu.add_column("", style="dim")
        menu.add_row("1", "🗂 מיון קבצים",         "לפי תאריך / סוג / מצלמה")
        menu.add_row("2", "✏️  שינוי שם",           "תבניות מתקדמות עם EXIF")
        menu.add_row("3", "🖼 שינוי גודל",          "resize + convert + quality")
        menu.add_row("4", "💧 ווטרמארק",            "הוספת טקסט על תמונות")
        menu.add_row("5", "🔍 מציאת כפולים",        "MD5 duplicate detection")
        menu.add_row("6", "📊 ניתוח תיקייה",        "סטטיסטיקות ומצלמות")
        menu.add_row("7", "⚡ Pipeline מלא",         "שרשרת עיבוד בהגדרה אחת")
        menu.add_row("0", "יציאה",                  "")
        console.print(menu)

        choice = Prompt.ask("[purple]בחר[/purple]",
                            choices=["0","1","2","3","4","5","6","7"], default="1")
        if choice == "0":
            console.print("\n[purple]Happy shooting! 📷[/purple]\n"); break

        console.print()
        try:
            if choice == "1":
                folder = Prompt.ask("תיקיית מקור")
                output = Prompt.ask("תיקיית יעד", default="./sorted")
                by     = Prompt.ask("מיון לפי", choices=["date","type","camera"], default="date")
                dry    = Confirm.ask("Dry run (בלי שינויים אמיתיים)?", default=True)
                files  = find_images(folder)
                info(f"נמצאו {len(files)} קבצים")
                if dry or Confirm.ask("להמשיך?"):
                    if by == "date":   r = sort_by_date(files, output, dry)
                    elif by == "type": r = sort_by_type(files, output, dry)
                    else:              r = sort_by_camera(files, output, dry)
                    ok(f"הושלם: {r}")

            elif choice == "2":
                folder  = Prompt.ask("תיקיית מקור")
                output  = Prompt.ask("תיקיית יעד", default="./renamed")
                console.print("[dim]תבניות: {date} {datetime} {counter} {camera} {original} {year} {month} {day}[/dim]")
                pattern = Prompt.ask("תבנית שם", default="{date}_{counter:04d}")
                dry     = Confirm.ask("Dry run?", default=True)
                files   = find_images(folder)
                results = rename_files(files, pattern, output, dry_run=dry)
                t = Table(box=box.SIMPLE)
                t.add_column("שם מקורי", style="dim"); t.add_column("שם חדש", style="cyan")
                for old, new in results[:20]: t.add_row(old, new)
                console.print(t)
                if len(results) > 20: info(f"...ועוד {len(results)-20} קבצים")

            elif choice == "3":
                folder  = Prompt.ask("תיקיית מקור")
                output  = Prompt.ask("תיקיית יעד", default="./resized")
                mode    = Prompt.ask("מצב", choices=["max_side","width","height"], default="max_side")
                size    = int(Prompt.ask("גודל (pixels)", default="1920"))
                quality = int(Prompt.ask("איכות JPEG (1-95)", default="85"))
                convert = Prompt.ask("המר פורמט (ריק=אין שינוי)", default="")
                dry     = Confirm.ask("Dry run?", default=True)
                files   = find_images(folder)
                kwargs  = {"quality": quality, "dry_run": dry,
                           "convert_to": convert or None}
                if mode == "max_side": kwargs["max_side"] = size
                elif mode == "width":  kwargs["width"]    = size
                else:                  kwargs["height"]   = size
                r = resize_images(files, output, **kwargs)
                ok(f"הושלם: {r}")

            elif choice == "4":
                folder   = Prompt.ask("תיקיית מקור")
                output   = Prompt.ask("תיקיית יעד", default="./watermarked")
                text     = Prompt.ask("טקסט ווטרמארק", default="© dory photo art")
                position = Prompt.ask("מיקום", choices=["bottom-right","bottom-left",
                                      "top-right","top-left","center"], default="bottom-right")
                opacity  = float(Prompt.ask("שקיפות (0.1-1.0)", default="0.6"))
                font_size= int(Prompt.ask("גודל גופן", default="36"))
                dry      = Confirm.ask("Dry run?", default=True)
                files    = find_images(folder)
                r = add_watermark(files, text, output, position, opacity, font_size, dry)
                ok(f"הושלם: {r}")

            elif choice == "5":
                folder = Prompt.ask("תיקיית מקור")
                files  = find_images(folder)
                info(f"סורק {len(files)} קבצים...")
                dups = find_duplicates(files)
                if not dups:
                    ok("לא נמצאו כפולים!")
                else:
                    warn(f"נמצאו {len(dups)} קבוצות כפולים:")
                    for h, paths in list(dups.items())[:10]:
                        console.print(f"  [red]{h[:8]}...[/red]")
                        for p in paths:
                            console.print(f"    [dim]{p}[/dim]")
                    if Confirm.ask("למחוק כפולים? (ישמר הראשון בכל קבוצה)", default=False):
                        deleted = 0
                        for paths in dups.values():
                            for p in paths[1:]:
                                p.unlink()
                                deleted += 1
                        ok(f"נמחקו {deleted} כפולים")

            elif choice == "6":
                folder = Prompt.ask("תיקיית מקור")
                info("מנתח...")
                stats = analyze_folder(folder)
                if not stats:
                    warn("לא נמצאו קבצים"); continue

                s = Table(box=box.SIMPLE, show_header=False, padding=(0,2))
                s.add_column(style="dim"); s.add_column(style="bold white")
                s.add_row("קבצים סה\"כ",   str(stats["total_files"]))
                s.add_row("נפח כולל",      f"{stats['total_size_gb']} GB")
                s.add_row("רזולוציה ממוצעת", f"{stats['avg_mpx']} MP")
                console.print(Panel(s, title="[purple]📊 סטטיסטיקות[/purple]", border_style="purple"))

                t1 = Table(title="סוגי קבצים", box=box.SIMPLE)
                t1.add_column("סוג",style="cyan"); t1.add_column("כמות")
                for ext, cnt in stats["by_extension"].items():
                    t1.add_row(ext, str(cnt))

                t2 = Table(title="מצלמות", box=box.SIMPLE)
                t2.add_column("מצלמה",style="yellow"); t2.add_column("קבצים")
                for cam, cnt in stats["cameras"].items():
                    t2.add_row(cam, str(cnt))

                from rich.columns import Columns
                console.print(Columns([t1, t2]))

            elif choice == "7":
                console.print("[bold]⚡ הגדרת Pipeline[/bold]")
                folder  = Prompt.ask("תיקיית מקור")
                output  = Prompt.ask("תיקיית יעד", default="./pipeline_output")
                wm_text = Prompt.ask("ווטרמארק (ריק=בלי)", default="© dory photo art")
                max_s   = int(Prompt.ask("גודל מקסימלי (px)", default="2048"))
                pattern = Prompt.ask("תבנית שם", default="{date}_{counter:04d}")
                sort_by = Prompt.ask("מיון", choices=["date","type","none"], default="date")
                dry     = Confirm.ask("Dry run?", default=True)

                p = Pipeline(folder, output)
                if sort_by != "none": p.add_sort(sort_by)
                p.add_resize(max_s)
                if wm_text: p.add_watermark(wm_text)
                p.add_rename(pattern)

                info(f"Pipeline: {len(p.steps)} שלבים")
                for i, (name, params) in enumerate(p.steps, 1):
                    console.print(f"  {i}. [cyan]{name}[/cyan] — {params}")

                if Confirm.ask("הרץ?", default=True):
                    log = p.run(dry_run=dry)
                    for entry in log:
                        info(entry)

        except KeyboardInterrupt:
            console.print("\n[dim]← תפריט[/dim]")
        except Exception as e:
            err(f"שגיאה: {e}")

        console.print()
        if not Confirm.ask("[dim]חזרה לתפריט?[/dim]", default=True):
            console.print("\n[purple]Happy shooting! 📷[/purple]\n"); break


# ══════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════

def cli_main():
    parser = argparse.ArgumentParser(description="Photo Pipeline — by rainbowcamel")
    sub = parser.add_subparsers(dest="cmd")

    # run (pipeline)
    r = sub.add_parser("run", help="הרץ pipeline מלא")
    r.add_argument("--input",  required=True)
    r.add_argument("--output", required=True)
    r.add_argument("--watermark", default="")
    r.add_argument("--max-size", type=int, default=2048)
    r.add_argument("--pattern", default="{date}_{counter:04d}")
    r.add_argument("--sort",  choices=["date","type","none"], default="date")
    r.add_argument("--dry-run", action="store_true")

    # watermark
    w = sub.add_parser("watermark", help="הוסף ווטרמארק")
    w.add_argument("--input",    required=True)
    w.add_argument("--output",   required=True)
    w.add_argument("--text",     required=True)
    w.add_argument("--position", default="bottom-right")
    w.add_argument("--opacity",  type=float, default=0.6)
    w.add_argument("--dry-run",  action="store_true")

    # sort
    s = sub.add_parser("sort", help="מיין קבצים")
    s.add_argument("--input",  required=True)
    s.add_argument("--output", required=True)
    s.add_argument("--by",     choices=["date","type","camera"], default="date")
    s.add_argument("--dry-run",action="store_true")

    # resize
    rz = sub.add_parser("resize", help="שנה גודל")
    rz.add_argument("--input",   required=True)
    rz.add_argument("--output",  required=True)
    rz.add_argument("--width",   type=int)
    rz.add_argument("--height",  type=int)
    rz.add_argument("--max-side",type=int)
    rz.add_argument("--quality", type=int, default=85)
    rz.add_argument("--convert", default=None)
    rz.add_argument("--dry-run", action="store_true")

    # rename
    rn = sub.add_parser("rename", help="שנה שם")
    rn.add_argument("--input",   required=True)
    rn.add_argument("--output",  required=True)
    rn.add_argument("--pattern", default="{date}_{counter:04d}")
    rn.add_argument("--dry-run", action="store_true")

    # stats
    st = sub.add_parser("stats", help="ניתוח תיקייה")
    st.add_argument("--input", required=True)

    # duplicates
    dp = sub.add_parser("duplicates", help="מצא כפולים")
    dp.add_argument("--input",  required=True)
    dp.add_argument("--delete", action="store_true")

    args = parser.parse_args()

    if args.cmd == "run":
        p = Pipeline(args.input, args.output)
        if args.sort != "none": p.add_sort(args.sort)
        p.add_resize(args.max_size)
        if args.watermark: p.add_watermark(args.watermark)
        p.add_rename(args.pattern)
        p.run(dry_run=args.dry_run)

    elif args.cmd == "watermark":
        files = find_images(args.input)
        r = add_watermark(files, args.text, args.output,
                          args.position, args.opacity, dry_run=args.dry_run)
        print(r)

    elif args.cmd == "sort":
        files = find_images(args.input)
        if args.by == "date":   r = sort_by_date(files, args.output, args.dry_run)
        elif args.by == "type": r = sort_by_type(files, args.output, args.dry_run)
        else:                   r = sort_by_camera(files, args.output, args.dry_run)
        print(r)

    elif args.cmd == "resize":
        files = find_images(args.input)
        r = resize_images(files, args.output,
                          width=args.width, height=args.height,
                          max_side=args.max_size,
                          quality=args.quality, convert_to=args.convert,
                          dry_run=args.dry_run)
        print(r)

    elif args.cmd == "rename":
        files = find_images(args.input)
        results = rename_files(files, args.pattern, args.output, dry_run=args.dry_run)
        for old, new in results: print(f"{old} → {new}")

    elif args.cmd == "stats":
        stats = analyze_folder(args.input)
        print(json.dumps(stats, indent=2, ensure_ascii=False, default=str))

    elif args.cmd == "duplicates":
        files = find_images(args.input)
        dups  = find_duplicates(files)
        if not dups: print("No duplicates found")
        else:
            for h, paths in dups.items():
                print(f"\n{h[:8]}:")
                for p in paths: print(f"  {p}")
            if args.delete:
                deleted = sum(1 for paths in dups.values()
                              for p in paths[1:] if (p.unlink() or True))
                print(f"Deleted {deleted} files")
    else:
        parser.print_help()


# ══════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════

if __name__ == "__main__":
    if len(sys.argv) == 1:
        tui_main()
    else:
        cli_main()
