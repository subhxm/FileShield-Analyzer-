"""
╔══════════════════════════════════════════════════════════════════╗
║         SENTINEL — AI-Powered Malware Analysis Suite            ║
║         Portfolio-Grade SOC Terminal  |  v6.0 ULTRA             ║
╚══════════════════════════════════════════════════════════════════╝
Dependencies:
    pip install magika pandas matplotlib
"""

import os
import hashlib
import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path
import threading
import pandas as pd
import queue
import math
import time

try:
    import matplotlib
    matplotlib.use("TkAgg")
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    from matplotlib.figure import Figure
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

try:
    from magika import Magika
    HAS_MAGIKA = True
except ImportError:
    HAS_MAGIKA = False

# ═══════════════════════════════════════════════════════════════════
#  DESIGN TOKENS  — SOC Terminal Aesthetic
# ═══════════════════════════════════════════════════════════════════
C = {
    "bg":          "#0a0e17",
    "surface":     "#0d1321",
    "card":        "#111827",
    "card_bright": "#1a2236",
    "border":      "#1e2d45",
    "border_glow": "#2563eb",
    "text":        "#cdd9f0",
    "text_dim":    "#5a7099",
    "text_bright": "#e8f0ff",
    "accent":      "#3b82f6",   # Electric blue
    "red":         "#f43f5e",   # Critical / Malicious
    "orange":      "#f97316",   # Suspicious
    "green":       "#22c55e",   # Safe
    "cyan":        "#06b6d4",   # Info
    "yellow":      "#eab308",   # Warning
    "purple":      "#a855f7",   # AI Detected
}

FONT_MONO  = ("Consolas", 10)
FONT_MONO_LG = ("Consolas", 12, "bold")
FONT_UI    = ("Segoe UI", 9)
FONT_UI_BOLD = ("Segoe UI", 9, "bold")
FONT_TITLE = ("Segoe UI", 14, "bold")
FONT_CARD  = ("Consolas", 24, "bold")
FONT_LABEL = ("Segoe UI", 8, "bold")

# High-risk labels from Magika
MALICIOUS_LABELS = {
    "elf", "exe", "mach-o", "macho", "pe", "shell", "bat", "cmd",
    "powershell", "vba", "vbs", "js", "jse", "wsf", "hta",
    "com", "scr", "pif", "reg", "lnk", "jar", "apk"
}

SUSPICIOUS_EXTS = {".exe", ".elf", ".dll", ".so", ".dylib", ".bat",
                   ".cmd", ".ps1", ".vbs", ".js", ".jar", ".apk",
                   ".scr", ".pif", ".hta", ".reg", ".lnk"}

# ═══════════════════════════════════════════════════════════════════
#  ANIMATED CANVAS BACKGROUND
# ═══════════════════════════════════════════════════════════════════
class GridBackground(tk.Canvas):
    """Animated hex-grid scanline background for the SOC aesthetic."""

    def __init__(self, parent, **kwargs):
        super().__init__(parent, bg=C["bg"], highlightthickness=0, **kwargs)
        self._dots = []
        self._tick = 0
        self.bind("<Configure>", self._on_resize)
        self._draw_grid()
        self._animate()

    def _on_resize(self, event=None):
        self.delete("grid")
        self._draw_grid()

    def _draw_grid(self):
        w = self.winfo_reqwidth() or 1300
        h = self.winfo_reqheight() or 850
        step = 40
        for x in range(0, w + step, step):
            self.create_line(x, 0, x, h, fill="#0f1825", width=1, tags="grid")
        for y in range(0, h + step, step):
            self.create_line(0, y, w, y, fill="#0f1825", width=1, tags="grid")
        # Corner accent lines
        self.create_line(0, 0, 200, 0, fill=C["accent"], width=2, tags="grid")
        self.create_line(0, 0, 0, 60, fill=C["accent"], width=2, tags="grid")

    def _animate(self):
        self._tick += 1
        # Pulse the top accent line
        alpha = int(128 + 120 * math.sin(self._tick * 0.05))
        hex_color = "#{:02x}{:02x}{:02x}".format(
            int(0x3b * alpha / 255),
            int(0x82 * alpha / 255),
            int(0xf6 * alpha / 255)
        )
        self.itemconfig("grid", fill="#0f1825")
        self.after(60, self._animate)


# ═══════════════════════════════════════════════════════════════════
#  GLOWING CARD WIDGET
# ═══════════════════════════════════════════════════════════════════
class GlowCard(tk.Frame):
    """Summary card with hover glow and animated count."""

    def __init__(self, parent, label, color, col):
        super().__init__(parent, bg=C["card"], cursor="hand2")
        self._color = color
        self._label = label
        self._value = 0
        self._target = 0
        self._animating = False

        # Border canvas trick for rounded-ish glow
        self.config(highlightbackground=color, highlightthickness=1,
                    padx=18, pady=14)

        tk.Label(self, text=label, bg=C["card"], fg=C["text_dim"],
                 font=FONT_LABEL).pack(anchor="w")

        self._icon = tk.Label(self, text=self._get_icon(), bg=C["card"],
                               fg=color, font=("Segoe UI Emoji", 16))
        self._icon.pack(anchor="w")

        self._val_lbl = tk.Label(self, text="0", bg=C["card"], fg=color,
                                  font=FONT_CARD)
        self._val_lbl.pack(anchor="w")

        self._bar = tk.Canvas(self, bg=C["card"], height=3,
                               highlightthickness=0, width=120)
        self._bar.pack(anchor="w", pady=(6, 0))
        self._bar.create_rectangle(0, 0, 0, 3, fill=color, outline="",
                                    tags="fill")

        # Hover glow
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        for w in (self._val_lbl, self._icon):
            w.bind("<Enter>", self._on_enter)
            w.bind("<Leave>", self._on_leave)

    def _get_icon(self):
        icons = {
            C["cyan"]:   "◈",
            C["green"]:  "◉",
            C["orange"]: "◆",
            C["red"]:    "⬟",
        }
        return icons.get(self._color, "●")

    def _on_enter(self, e=None):
        self.config(highlightbackground=C["text_bright"], highlightthickness=2)

    def _on_leave(self, e=None):
        self.config(highlightbackground=self._color, highlightthickness=1)

    def set_value(self, val, max_val=1):
        self._target = val
        self._val_lbl.config(text=str(val))
        # Update progress bar
        bar_w = max(0, min(120, int(120 * val / max(max_val, 1))))
        self._bar.coords("fill", 0, 0, bar_w, 3)

    def flash(self):
        """Flash red for malicious detection."""
        orig = self._color
        self._val_lbl.config(fg=C["red"])
        self.after(300, lambda: self._val_lbl.config(fg=orig))


# ═══════════════════════════════════════════════════════════════════
#  TERMINAL LOG WIDGET
# ═══════════════════════════════════════════════════════════════════
class TerminalLog(tk.Frame):
    """Scrolling terminal-style log panel."""

    def __init__(self, parent, **kwargs):
        super().__init__(parent, bg=C["surface"], **kwargs)
        header = tk.Frame(self, bg=C["surface"])
        header.pack(fill="x", padx=8, pady=(6, 0))
        tk.Label(header, text="● TERMINAL LOG", bg=C["surface"],
                 fg=C["accent"], font=FONT_LABEL).pack(side="left")
        self._clear_btn = tk.Label(header, text="[CLR]", bg=C["surface"],
                                    fg=C["text_dim"], font=FONT_LABEL,
                                    cursor="hand2")
        self._clear_btn.pack(side="right")
        self._clear_btn.bind("<Button-1>", lambda e: self.clear())

        self._text = tk.Text(self, bg=C["surface"], fg=C["text"],
                              font=FONT_MONO, state="disabled",
                              wrap="none", insertbackground=C["accent"],
                              selectbackground=C["border_glow"],
                              highlightthickness=0, relief="flat",
                              height=8)
        self._text.pack(fill="both", expand=True, padx=8, pady=6)

        sb = ttk.Scrollbar(self, command=self._text.yview)
        self._text["yscrollcommand"] = sb.set
        sb.pack(side="right", fill="y")

        # Tag colours
        self._text.tag_config("ok",   foreground=C["green"])
        self._text.tag_config("warn", foreground=C["orange"])
        self._text.tag_config("crit", foreground=C["red"])
        self._text.tag_config("info", foreground=C["cyan"])
        self._text.tag_config("dim",  foreground=C["text_dim"])

    def log(self, msg, level="info"):
        ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:12]
        line = f"[{ts}]  {msg}\n"
        self._text.config(state="normal")
        self._text.insert("end", line, level)
        self._text.see("end")
        self._text.config(state="disabled")

    def clear(self):
        self._text.config(state="normal")
        self._text.delete("1.0", "end")
        self._text.config(state="disabled")


# ═══════════════════════════════════════════════════════════════════
#  DASHBOARD WINDOW (Charts & Analytics)
# ═══════════════════════════════════════════════════════════════════
class DashboardWindow(tk.Toplevel):
    def __init__(self, parent, scan_results, stats):
        super().__init__(parent)
        self.title("SENTINEL — Analytics Dashboard")
        self.geometry("900x620")
        self.configure(bg=C["bg"])
        self.resizable(True, True)
        self._results = scan_results
        self._stats = stats
        self._build()

    def _build(self):
        # Header
        hdr = tk.Frame(self, bg=C["card"], pady=12)
        hdr.pack(fill="x")
        tk.Label(hdr, text="◈ THREAT ANALYTICS DASHBOARD",
                 bg=C["card"], fg=C["accent"], font=FONT_TITLE).pack(side="left", padx=20)
        ts = datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S")
        tk.Label(hdr, text=ts, bg=C["card"], fg=C["text_dim"],
                 font=FONT_MONO).pack(side="right", padx=20)

        if not HAS_MATPLOTLIB:
            tk.Label(self, text="⚠  matplotlib not installed.\npip install matplotlib",
                     bg=C["bg"], fg=C["orange"], font=FONT_TITLE,
                     justify="center").pack(expand=True)
            return

        # ── Charts ──────────────────────────────────────────────────
        chart_frame = tk.Frame(self, bg=C["bg"])
        chart_frame.pack(fill="both", expand=True, padx=15, pady=10)

        fig = Figure(figsize=(11, 5), facecolor=C["bg"])
        fig.subplots_adjust(wspace=0.35)

        # PIE chart
        ax1 = fig.add_subplot(1, 2, 1)
        safe = self._stats.get("safe", 0)
        susp = self._stats.get("suspicious", 0)
        mali = self._stats.get("malicious", 0)
        sizes = [safe, susp, mali]
        labels = ['SAFE', 'SUSPICIOUS', 'MALICIOUS']
        colors = [C["green"], C["orange"], C["red"]]
        explode = (0, 0.05, 0.12)
        non_zero = [(s, l, c, ex) for s, l, c, ex in zip(sizes, labels, colors, explode) if s > 0]

        if non_zero:
            s_, l_, c_, ex_ = zip(*non_zero)
            wedges, texts, autotexts = ax1.pie(
                s_, labels=l_, colors=c_, explode=ex_,
                autopct='%1.1f%%', startangle=140,
                wedgeprops=dict(linewidth=1.5, edgecolor=C["bg"]),
                textprops={'color': C["text"], 'fontsize': 9}
            )
            for at in autotexts:
                at.set_color(C["bg"])
                at.set_fontweight("bold")
        else:
            ax1.text(0, 0, "NO DATA", color=C["text_dim"], ha='center', fontsize=12)

        ax1.set_facecolor(C["bg"])
        ax1.set_title("Threat Distribution", color=C["text"], fontsize=11, pad=12)

        # BAR chart — file type breakdown
        ax2 = fig.add_subplot(1, 2, 2)
        type_counts = {}
        for row in self._results:
            ft = row[2] if len(row) > 2 else "UNKNOWN"
            type_counts[ft] = type_counts.get(ft, 0) + 1

        if type_counts:
            sorted_types = sorted(type_counts.items(), key=lambda x: -x[1])[:10]
            types, counts = zip(*sorted_types)
            bar_colors = [C["red"] if t.lower() in MALICIOUS_LABELS else
                          C["orange"] if any(t.lower().startswith(x) for x in ["js", "vb", "ps"]) else
                          C["accent"] for t in types]
            bars = ax2.barh(list(types), list(counts), color=bar_colors,
                            edgecolor=C["bg"], linewidth=0.8)
            ax2.set_facecolor(C["bg"])
            ax2.tick_params(colors=C["text"], labelsize=8)
            ax2.spines[:].set_color(C["border"])
            ax2.xaxis.label.set_color(C["text_dim"])
            for bar in bars:
                w = bar.get_width()
                ax2.text(w + 0.1, bar.get_y() + bar.get_height() / 2,
                         str(int(w)), va='center', color=C["text_dim"], fontsize=8)
        else:
            ax2.text(0.5, 0.5, "NO DATA", color=C["text_dim"],
                     ha='center', transform=ax2.transAxes, fontsize=12)

        ax2.set_title("File Type Distribution", color=C["text"], fontsize=11, pad=12)

        fig.patch.set_facecolor(C["bg"])

        canvas = FigureCanvasTkAgg(fig, master=chart_frame)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True)

        # ── Alert ticker ─────────────────────────────────────────────
        mali_files = [r[0] for r in self._results if len(r) > 3 and r[3] == "MALICIOUS"]
        if mali_files:
            alert_frame = tk.Frame(self, bg=C["red"], pady=6)
            alert_frame.pack(fill="x")
            self._alert_lbl = tk.Label(
                alert_frame,
                text=f"⚠  CRITICAL THREAT DETECTED  |  {len(mali_files)} MALICIOUS FILE(S)",
                bg=C["red"], fg="white", font=FONT_UI_BOLD
            )
            self._alert_lbl.pack()
            self._blink()

    def _blink(self):
        current = self._alert_lbl.cget("bg")
        next_c = C["card"] if current == C["red"] else C["red"]
        self._alert_lbl.config(bg=next_c)
        self.after(600, self._blink)


# ═══════════════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ═══════════════════════════════════════════════════════════════════
class SentinelApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("SENTINEL  ◈  AI Malware Analysis Suite  v6.0")
        self.root.geometry("1320x860")
        self.root.minsize(900, 600)
        self.root.configure(bg=C["bg"])

        if HAS_MAGIKA:
            self.magika = Magika()
        else:
            self.magika = None

        self.scan_results: list[tuple] = []
        self.gui_queue = queue.Queue()
        self.target_path: str = ""
        self.stats = {"total": 0, "safe": 0, "suspicious": 0, "malicious": 0}
        self._scanning = False

        self._build_ui()
        self._listen_queue()

    # ── UI Construction ──────────────────────────────────────────────
    def _build_ui(self):
        self._build_navbar()
        self._build_cards()
        self._build_toolbar()
        self._build_table()
        self._build_terminal()
        self._build_statusbar()

    def _build_navbar(self):
        nav = tk.Frame(self.root, bg=C["card"], height=56)
        nav.pack(fill="x")
        nav.pack_propagate(False)

        # Left brand
        brand = tk.Frame(nav, bg=C["card"])
        brand.pack(side="left", padx=20, pady=10)
        tk.Label(brand, text="◈", bg=C["card"], fg=C["accent"],
                 font=("Segoe UI", 18, "bold")).pack(side="left")
        tk.Label(brand, text="  SENTINEL", bg=C["card"], fg=C["text_bright"],
                 font=("Segoe UI", 14, "bold")).pack(side="left")
        tk.Label(brand, text="  AI MALWARE ANALYSIS SUITE  v6.0",
                 bg=C["card"], fg=C["text_dim"],
                 font=("Segoe UI", 9)).pack(side="left")

        # Right: time + magika status
        right = tk.Frame(nav, bg=C["card"])
        right.pack(side="right", padx=20)

        magika_status = "MAGIKA: ONLINE" if HAS_MAGIKA else "MAGIKA: MISSING"
        magika_color  = C["green"] if HAS_MAGIKA else C["orange"]
        tk.Label(right, text=magika_status, bg=C["card"], fg=magika_color,
                 font=FONT_MONO).pack(side="right", padx=12)

        self._clock_lbl = tk.Label(right, text="", bg=C["card"], fg=C["text_dim"],
                                    font=FONT_MONO)
        self._clock_lbl.pack(side="right")
        self._tick_clock()

        # Separator line
        sep = tk.Frame(self.root, bg=C["accent"], height=1)
        sep.pack(fill="x")

    def _tick_clock(self):
        self._clock_lbl.config(text=datetime.datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        self.root.after(1000, self._tick_clock)

    def _build_cards(self):
        cf = tk.Frame(self.root, bg=C["bg"])
        cf.pack(fill="x", padx=20, pady=(12, 6))

        self.card_total  = GlowCard(cf, "TOTAL SCANNED", C["cyan"], 0)
        self.card_safe   = GlowCard(cf, "SAFE FILES",    C["green"], 1)
        self.card_susp   = GlowCard(cf, "SUSPICIOUS",    C["orange"], 2)
        self.card_mali   = GlowCard(cf, "MALICIOUS",     C["red"], 3)

        for i, card in enumerate([self.card_total, self.card_safe,
                                   self.card_susp, self.card_mali]):
            card.grid(row=0, column=i, padx=8, sticky="nsew")
            cf.grid_columnconfigure(i, weight=1)

    def _build_toolbar(self):
        tb = tk.Frame(self.root, bg=C["surface"], pady=10)
        tb.pack(fill="x", padx=20, pady=(0, 4))

        # Path display
        self._path_var = tk.StringVar(value="No directory selected  —  choose a target folder to begin scan")
        path_lbl = tk.Label(tb, textvariable=self._path_var, bg=C["surface"],
                             fg=C["text_dim"], font=FONT_MONO, anchor="w")
        path_lbl.pack(side="left", padx=10, fill="x", expand=True)

        def btn(text, color, cmd, side="right"):
            b = tk.Button(tb, text=text, bg=color, fg=C["bg"] if color != C["surface"] else C["text"],
                          font=FONT_UI_BOLD, relief="flat", cursor="hand2",
                          padx=14, pady=5, command=cmd,
                          activebackground=C["border_glow"], activeforeground="white")
            b.pack(side=side, padx=6)
            return b

        btn("📊  DASHBOARD", C["purple"], self._open_dashboard)
        self._csv_btn = btn("⬇  CSV REPORT", C["green"], self._export_csv)
        self._scan_btn = btn("▶  START SCAN", C["accent"], self._start_scan)
        btn("📁  SELECT FOLDER", C["card_bright"], self._browse, side="left")

    def _build_table(self):
        outer = tk.Frame(self.root, bg=C["bg"])
        outer.pack(fill="both", expand=True, padx=20, pady=(4, 0))

        # Table header label
        hdr = tk.Frame(outer, bg=C["card"], pady=6)
        hdr.pack(fill="x")
        tk.Label(hdr, text="◉  SCAN RESULTS — FILE FORENSICS TABLE",
                 bg=C["card"], fg=C["accent"], font=FONT_UI_BOLD).pack(side="left", padx=12)
        self._row_count_lbl = tk.Label(hdr, text="0 entries",
                                        bg=C["card"], fg=C["text_dim"], font=FONT_MONO)
        self._row_count_lbl.pack(side="right", padx=12)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("SOC.Treeview",
                         background=C["surface"],
                         foreground=C["text"],
                         fieldbackground=C["surface"],
                         rowheight=28,
                         borderwidth=0,
                         font=FONT_MONO)
        style.configure("SOC.Treeview.Heading",
                         background=C["card"],
                         foreground=C["text_dim"],
                         font=FONT_LABEL,
                         relief="flat",
                         borderwidth=0)
        style.map("SOC.Treeview",
                  background=[("selected", C["border_glow"])],
                  foreground=[("selected", "white")])

        cols = ("filename", "size", "sha256", "ai_type", "ext", "status", "timestamp")
        self.tree = ttk.Treeview(outer, columns=cols, show="headings",
                                  style="SOC.Treeview", selectmode="browse")

        headers = {
            "filename":  ("FILE NAME",   220, "w"),
            "size":      ("SIZE",         70, "e"),
            "sha256":    ("SHA-256 (partial)", 160, "w"),
            "ai_type":   ("AI DETECTED",  120, "w"),
            "ext":       ("EXTENSION",     70, "center"),
            "status":    ("STATUS",        110, "center"),
            "timestamp": ("TIMESTAMP",     90, "center"),
        }
        for col, (text, width, anchor) in headers.items():
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor=anchor, minwidth=40)

        # Scrollbars
        vsb = ttk.Scrollbar(outer, orient="vertical",   command=self.tree.yview)
        hsb = ttk.Scrollbar(outer, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")

        # Row tags for color coding
        self.tree.tag_configure("SAFE",       foreground=C["green"])
        self.tree.tag_configure("SUSPICIOUS", foreground=C["orange"])
        self.tree.tag_configure("MALICIOUS",  foreground=C["red"])
        self.tree.tag_configure("SPOOFED",    foreground=C["yellow"])

    def _build_terminal(self):
        self.terminal = TerminalLog(self.root)
        self.terminal.pack(fill="x", padx=20, pady=(4, 0))

    def _build_statusbar(self):
        self._status_var = tk.StringVar(value="SENTINEL READY  —  Select a directory and start scan")
        sb = tk.Frame(self.root, bg=C["card"], pady=5)
        sb.pack(fill="x", side="bottom")
        tk.Label(sb, textvariable=self._status_var, bg=C["card"],
                 fg=C["text_dim"], font=FONT_MONO, anchor="w").pack(side="left", padx=12)
        self._progress_var = tk.StringVar(value="")
        tk.Label(sb, textvariable=self._progress_var, bg=C["card"],
                 fg=C["accent"], font=FONT_MONO).pack(side="right", padx=12)

    # ── Actions ─────────────────────────────────────────────────────
    def _browse(self):
        path = filedialog.askdirectory(title="Select Target Directory for Scan")
        if path:
            self.target_path = path
            short = path if len(path) < 70 else "…" + path[-67:]
            self._path_var.set(f"TARGET  ▸  {short}")
            self.terminal.log(f"Target selected: {path}", "info")
            self._status_var.set(f"Target set: {path}")

    def _start_scan(self):
        if not self.target_path:
            messagebox.showwarning("No Target", "Please select a directory first.")
            return
        if self._scanning:
            return

        self.scan_results.clear()
        self.stats = {"total": 0, "safe": 0, "suspicious": 0, "malicious": 0}
        self.tree.delete(*self.tree.get_children())
        self._row_count_lbl.config(text="0 entries")
        self.terminal.log("═" * 60, "dim")
        self.terminal.log("DEEP SCAN INITIATED", "info")
        self.terminal.log(f"Target: {self.target_path}", "dim")

        self._scanning = True
        self._scan_btn.config(text="◼  SCANNING…", bg=C["orange"], state="disabled")
        threading.Thread(target=self._scan_engine, args=(self.target_path,),
                         daemon=True).start()

    def _scan_engine(self, path: str):
        files = [p for p in Path(path).rglob("*") if p.is_file()]
        total = len(files)
        self.gui_queue.put(("log", (f"Found {total} files to analyse", "info")))

        for idx, f in enumerate(files, 1):
            try:
                result = self._analyse_file(f)
                self.scan_results.append(result)
                self.stats["total"] += 1
                status = result[5]
                key = status.lower()
                if key in self.stats:
                    self.stats[key] += 1
                else:
                    self.stats["suspicious"] += 1

                self.gui_queue.put(("row", result))
                self.gui_queue.put(("progress", (idx, total)))

            except Exception as e:
                self.gui_queue.put(("log", (f"Error processing {f.name}: {e}", "warn")))

        self.gui_queue.put(("done", None))

    def _analyse_file(self, f: Path) -> tuple:
        # Size
        try:
            size_bytes = f.stat().st_size
            size_str = self._fmt_size(size_bytes)
        except Exception:
            size_str = "?"

        # SHA-256 (full hash of file contents, truncated for display)
        try:
            h = hashlib.sha256()
            with open(f, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            sha = h.hexdigest()
            sha_short = sha[:20] + "…"
        except Exception:
            sha = "ERR"
            sha_short = "ERR"

        # Magika AI type detection
        if self.magika:
            try:
                res = self.magika.identify_path(f)
                ai_label = res.output.ct_label
            except Exception:
                try:
                    res = self.magika.identify_path(f)
                    ai_label = getattr(res.output, "ct_label",
                                       getattr(res.output, "label", "unknown"))
                except Exception:
                    ai_label = "unknown"
        else:
            ai_label = "magika-missing"

        ext = f.suffix.lower().replace(".", "") or "none"
        ai_label_lower = ai_label.lower()

        # Classification logic
        if ai_label_lower in MALICIOUS_LABELS:
            status = "MALICIOUS"
        elif f.suffix.lower() in SUSPICIOUS_EXTS:
            status = "SUSPICIOUS"
        elif ext not in ("none", "unknown") and ext not in ai_label_lower and ai_label_lower not in ("unknown", "txt", "generic"):
            # Extension / content mismatch → likely spoofed
            status = "SPOOFED"
        else:
            status = "SAFE"

        ts = datetime.datetime.now().strftime("%H:%M:%S")
        return (f.name, size_str, sha_short, ai_label.upper(), f".{ext}" if ext != "none" else "—",
                status, ts)

    @staticmethod
    def _fmt_size(b: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if b < 1024:
                return f"{b:.1f} {unit}"
            b /= 1024
        return f"{b:.1f} TB"

    # ── Queue Listener ───────────────────────────────────────────────
    def _listen_queue(self):
        try:
            while True:
                kind, payload = self.gui_queue.get_nowait()
                if kind == "row":
                    self._add_row(payload)
                elif kind == "progress":
                    idx, total = payload
                    self._progress_var.set(f"{idx}/{total} files")
                    self._status_var.set(f"Scanning… {idx}/{total}")
                elif kind == "log":
                    msg, level = payload
                    self.terminal.log(msg, level)
                elif kind == "done":
                    self._scan_finished()
        except queue.Empty:
            pass
        self.root.after(80, self._listen_queue)

    def _add_row(self, data: tuple):
        status = data[5]
        tag = status if status in ("SAFE", "SUSPICIOUS", "MALICIOUS", "SPOOFED") else "SAFE"
        self.tree.insert("", "end", values=data, tags=(tag,))
        n = len(self.tree.get_children())
        self._row_count_lbl.config(text=f"{n} entries")

        # Update cards
        t = self.stats["total"]
        self.card_total.set_value(t, t)
        self.card_safe.set_value(self.stats["safe"], t)
        self.card_susp.set_value(self.stats["suspicious"], t)
        self.card_mali.set_value(self.stats["malicious"], t)

        if status == "MALICIOUS":
            self.card_mali.flash()
            self.terminal.log(f"[CRITICAL] {data[0]}  →  {data[3]}", "crit")
        elif status in ("SUSPICIOUS", "SPOOFED"):
            self.terminal.log(f"[WARNING]  {data[0]}  →  {data[3]}", "warn")

    def _scan_finished(self):
        self._scanning = False
        self._scan_btn.config(text="▶  START SCAN", bg=C["accent"], state="normal")
        self._progress_var.set("")
        total = self.stats["total"]
        self._status_var.set(
            f"Scan complete  —  {total} files  |  "
            f"{self.stats['safe']} safe  "
            f"{self.stats['suspicious']} suspicious  "
            f"{self.stats['malicious']} malicious"
        )
        self.terminal.log("═" * 60, "dim")
        self.terminal.log(f"SCAN COMPLETE  →  {total} files analysed", "ok")
        self.terminal.log(f"  SAFE: {self.stats['safe']}   SUSPICIOUS: {self.stats['suspicious']}   MALICIOUS: {self.stats['malicious']}", "info")

    # ── Dashboard ────────────────────────────────────────────────────
    def _open_dashboard(self):
        DashboardWindow(self.root, self.scan_results, self.stats)

    # ── CSV Export ───────────────────────────────────────────────────
    def _export_csv(self):
        if not self.scan_results:
            messagebox.showwarning("No Data", "Run a scan first before exporting.")
            return
        save_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV Files", "*.csv")],
            initialfile="Forensic_Report.csv",
            title="Save Forensic Report"
        )
        if not save_path:
            return
        cols = ["File Name", "Size", "SHA-256", "AI Detected Type", "Extension", "Status", "Timestamp"]
        df = pd.DataFrame(self.scan_results, columns=cols)
        df.to_csv(save_path, index=False)
        self.terminal.log(f"CSV report saved: {save_path}", "ok")
        messagebox.showinfo("Exported", f"Forensic report saved to:\n{save_path}")


# ═══════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ═══════════════════════════════════════════════════════════════════
def main():
    root = tk.Tk()

    # App icon (text-based fallback)
    try:
        root.iconbitmap(default="")
    except Exception:
        pass

    app = SentinelApp(root)

    # Startup log messages
    app.terminal.log("SENTINEL AI MALWARE ANALYSIS SUITE  v6.0", "info")
    app.terminal.log("Initialising subsystems…", "dim")
    if HAS_MAGIKA:
        app.terminal.log("Google Magika AI engine: ONLINE  ✓", "ok")
    else:
        app.terminal.log("Google Magika NOT found — pip install magika", "warn")
    if not HAS_MATPLOTLIB:
        app.terminal.log("Matplotlib NOT found — pip install matplotlib", "warn")
    app.terminal.log("Select a target directory and press ▶ START SCAN", "info")

    root.mainloop()


if __name__ == "__main__":
    main()