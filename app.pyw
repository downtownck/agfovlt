# -*- coding: utf-8 -*-
"""AGFO Vault - PIN ile acilan yerel sifre / API anahtari kasasi (Windows, tkinter).

Solda kategori ve kayit listesi, sagda secili kaydin icerigi. Metin dosyalari (veya klasorler)
pencereye surukleyip birakilarak eklenir. Icerik vault_core ile sifrelenir.

Komut satiri: --apply-update <hedef> --wait-pid <pid> (guncelleyici kipi), --selftest (derleme oz-testi).
"""
from __future__ import annotations

import os
import pathlib
import queue
import subprocess
import sys
import threading
import time

APP_DIR = pathlib.Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import tkinter as tk  # noqa: E402
from tkinter import filedialog, messagebox, ttk  # noqa: E402

import vault_core as core  # noqa: E402
import vault_update as upd  # noqa: E402
import vault_win as win  # noqa: E402

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD  # type: ignore
except Exception:  # kutuphane yoksa surukle-birak yerine "Dosya ekle" kullanilir
    TkinterDnD = None
    DND_FILES = None

VERSION = core.VERSION
FROZEN = bool(getattr(sys, 'frozen', False))
IS_WIN = core.IS_WIN
TITLE = 'AGFO Vault'

BG = '#f3f5f9'
PANEL = '#ffffff'
FG = '#1b2431'
MUTED = '#5d6878'
ACCENT = '#1f5fbf'
ACCENT_D = '#174a96'
BORDER = '#d7dde7'
SEL = '#dce8fb'
DANGER = '#b3261e'
OK_C = '#1e7a46'
WARN = '#8a5a00'
MONO = ('Consolas', 11)
UI = ('Segoe UI', 10)


def resource(rel: str) -> pathlib.Path:
    base = pathlib.Path(getattr(sys, '_MEIPASS', APP_DIR))
    return base / rel


# --------------------------------------------------------------------------- Windows panosu
def win_set_clipboard(text: str) -> bool:
    """Metni panoya koyar; Windows pano gecmisine (Win+V) ve bulut panosuna dusmemesini ister."""
    if not IS_WIN:
        return False
    try:
        import ctypes
        from ctypes import wintypes
        u32 = ctypes.WinDLL('user32', use_last_error=True)
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        u32.OpenClipboard.argtypes = [wintypes.HWND]
        u32.OpenClipboard.restype = wintypes.BOOL
        u32.EmptyClipboard.restype = wintypes.BOOL
        u32.CloseClipboard.restype = wintypes.BOOL
        u32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        u32.SetClipboardData.restype = wintypes.HANDLE
        u32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
        u32.RegisterClipboardFormatW.restype = wintypes.UINT
        k32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        k32.GlobalAlloc.restype = wintypes.HGLOBAL
        k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        k32.GlobalLock.restype = ctypes.c_void_p
        k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        k32.GlobalFree.argtypes = [wintypes.HGLOBAL]
        k32.GlobalFree.restype = wintypes.HGLOBAL

        def alloc(data: bytes):
            h = k32.GlobalAlloc(0x0002, len(data))          # GMEM_MOVEABLE
            if not h:
                return None
            p = k32.GlobalLock(h)
            if not p:
                k32.GlobalFree(h)
                return None
            ctypes.memmove(p, data, len(data))
            k32.GlobalUnlock(h)
            return h

        def put(fmt, data: bytes) -> bool:
            h = alloc(data)
            if not h:
                return False
            if not u32.SetClipboardData(fmt, h):
                k32.GlobalFree(h)
                return False
            return True

        for _ in range(20):
            if u32.OpenClipboard(None):
                break
            time.sleep(0.03)
        else:
            return False
        try:
            u32.EmptyClipboard()
            if not put(13, (text + '\0').encode('utf-16-le')):     # CF_UNICODETEXT
                return False
            zero = (0).to_bytes(4, 'little')
            for name in ('CanIncludeInClipboardHistory', 'CanUploadToCloudClipboard'):
                put(u32.RegisterClipboardFormatW(name), zero)
            put(u32.RegisterClipboardFormatW('ExcludeClipboardContentFromMonitorProcessing'), b'\0')
            return True
        finally:
            u32.CloseClipboard()
    except Exception:
        return False


def win_clear_clipboard() -> None:
    if not IS_WIN:
        return
    try:
        import ctypes
        u32 = ctypes.windll.user32
        if u32.OpenClipboard(None):
            try:
                u32.EmptyClipboard()
            finally:
                u32.CloseClipboard()
    except Exception:
        pass


# --------------------------------------------------------------------------- iletisim kutusu
class FieldsDialog:
    """Basit form: fields = [(anahtar, etiket, tur, varsayilan, secenekler)]; tur: text|pin|password|combo."""

    def __init__(self, parent, title, fields, ok_text='Tamam', validate=None):
        self.result = None
        self.validate = validate
        w = self.win = tk.Toplevel(parent)
        w.title(title)
        w.configure(bg=PANEL)
        w.transient(parent)
        w.resizable(False, False)
        body = tk.Frame(w, bg=PANEL, padx=18, pady=14)
        body.pack(fill='both', expand=True)
        self.vars = {}
        first = None
        for i, (key, label, kind, default, options) in enumerate(fields):
            tk.Label(body, text=label, bg=PANEL, fg=FG, font=UI, anchor='w').grid(row=i, column=0, sticky='w', pady=4, padx=(0, 10))
            var = tk.StringVar(value=default or '')
            if kind == 'combo':
                wid = ttk.Combobox(body, textvariable=var, values=options or [], width=30, font=UI)
            else:
                wid = ttk.Entry(body, textvariable=var, width=32, font=UI,
                                show='●' if kind in ('pin', 'password') else '')
                if kind == 'pin':
                    vc = (w.register(lambda P: P == '' or (P.isdigit() and len(P) <= core.PIN_MAX)), '%P')
                    wid.configure(validate='key', validatecommand=vc)
            wid.grid(row=i, column=1, sticky='ew', pady=4)
            self.vars[key] = var
            if first is None:
                first = wid
        self.err = tk.Label(body, text='', bg=PANEL, fg=DANGER, font=UI, anchor='w', justify='left', wraplength=380)
        self.err.grid(row=len(fields), column=0, columnspan=2, sticky='w')
        bar = tk.Frame(w, bg=PANEL, padx=18, pady=(0))
        bar.pack(fill='x', pady=(0, 14))
        ttk.Button(bar, text='Vazgeç', command=self.cancel).pack(side='right')
        ttk.Button(bar, text=ok_text, style='Accent.TButton', command=self.ok).pack(side='right', padx=(0, 8))
        w.bind('<Return>', lambda e: self.ok())
        w.bind('<Escape>', lambda e: self.cancel())
        w.protocol('WM_DELETE_WINDOW', self.cancel)
        w.update_idletasks()
        x = parent.winfo_rootx() + max(0, (parent.winfo_width() - w.winfo_reqwidth()) // 2)
        y = parent.winfo_rooty() + max(0, (parent.winfo_height() - w.winfo_reqheight()) // 3)
        w.geometry('+%d+%d' % (x, y))
        w.grab_set()
        if first is not None:
            first.focus_set()
            try:
                first.select_range(0, 'end')
            except tk.TclError:
                pass
        parent.wait_window(w)
        if isinstance(parent, tk.Toplevel):
            try:
                parent.grab_set()
            except tk.TclError:
                pass

    def ok(self):
        vals = {k: v.get() for k, v in self.vars.items()}
        if self.validate:
            msg = self.validate(vals)
            if msg:
                self.err.configure(text=msg)
                return
        self.result = vals
        self.win.destroy()

    def cancel(self):
        self.result = None
        self.win.destroy()


# --------------------------------------------------------------------------- uygulama
class App:
    def __init__(self):
        self.dnd = False
        root = None
        if TkinterDnD is not None:
            try:
                root = TkinterDnD.Tk()
                self.dnd = True
            except Exception:
                root = None
        self.root = root or tk.Tk()
        self.cfg = core.load_settings()
        self.vault = None
        self.current_id = None
        self.loading = False
        self.dirty = False
        self.save_job = None
        self.hidden = bool(self.cfg.get('hide_content'))
        self.last_activity = time.monotonic()
        self.clip_value = None
        self.clip_job = None
        self.gh_result = None
        self.busy = False
        self.q = queue.Queue()
        self.main = None
        self.lockf = None
        self.elevated = win.is_elevated()
        self.hk = None
        self.hk_target = 0
        self.hk_time = 0.0
        self.picker = None

        r = self.root
        r.title(TITLE)
        r.configure(bg=BG)
        r.minsize(760, 480)
        geo = self.cfg.get('geometry') or ''
        r.geometry(geo if geo else '1100x680')
        try:
            ico = resource('assets/agfo-vault.ico')
            if IS_WIN and ico.is_file():
                r.iconbitmap(default=str(ico))
        except Exception:
            pass
        self.scale = max(1.0, r.winfo_fpixels('1i') / 96.0)
        self._styles()
        r.protocol('WM_DELETE_WINDOW', self.on_close)
        for seq in ('<KeyPress>', '<ButtonPress>', '<MouseWheel>', '<Motion>'):
            r.bind_all(seq, self._activity, add='+')
        r.bind('<Unmap>', self._on_unmap, add='+')
        r.after(100, self._poll)
        r.after(5000, self._tick)
        self.show_lock()
        if self.elevated:
            self._allow_drop()
        self.start_hotkey()

    # ---- genel
    def _styles(self):
        st = ttk.Style(self.root)
        try:
            st.theme_use('clam')
        except tk.TclError:
            pass
        st.configure('.', font=UI, background=BG, foreground=FG)
        st.configure('TButton', padding=(10, 5), background=PANEL, bordercolor=BORDER, relief='flat')
        st.map('TButton', background=[('active', '#e9eef6')])
        st.configure('Accent.TButton', background=ACCENT, foreground='#ffffff', bordercolor=ACCENT, width=-6)
        st.map('Accent.TButton', background=[('active', ACCENT_D), ('disabled', '#9db5dc')],
               foreground=[('disabled', '#eef3fb')])
        st.configure('Tool.TButton', padding=(10, 4), background=BG, bordercolor=BG, width=-4)
        st.map('Tool.TButton', background=[('active', '#e3e9f3')])
        st.configure('Treeview', background=PANEL, fieldbackground=PANEL, foreground=FG, bordercolor=BORDER,
                     rowheight=int(26 * self.scale), font=UI)
        st.map('Treeview', background=[('selected', SEL)], foreground=[('selected', FG)])
        st.configure('TEntry', fieldbackground=PANEL, bordercolor=BORDER, padding=4)
        st.configure('TCheckbutton', background=PANEL)
        st.configure('TLabel', background=PANEL)
        st.configure('TPanedwindow', background=BORDER)

    def _activity(self, _e=None):
        self.last_activity = time.monotonic()

    def _poll(self):
        try:
            while True:
                self.q.get_nowait()()
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    def run_bg(self, fn):
        def post(cb):
            self.q.put(cb)
        threading.Thread(target=fn, args=(post,), daemon=True).start()

    def _tick(self):
        try:
            mins = int(self.cfg.get('auto_lock_min') or 0)
            if self.vault is not None and mins > 0 and time.monotonic() - self.last_activity > mins * 60:
                self.lock()
            if self.lockf is not None:
                self._update_lockout_label()
        finally:
            self.root.after(1000, self._tick)

    def _on_unmap(self, e):
        if e.widget is self.root and self.vault is not None and self.cfg.get('lock_on_minimize'):
            self.root.after(50, lambda: self.root.state() == 'iconic' and self.lock())

    def _clear_root(self):
        for f in (self.main, self.lockf):
            if f is not None:
                f.destroy()
        self.main = self.lockf = None

    # ---- kilit ekrani
    def show_lock(self):
        self._clear_root()
        f = self.lockf = tk.Frame(self.root, bg=BG)
        f.pack(fill='both', expand=True)
        card = tk.Frame(f, bg=PANEL, highlightbackground=BORDER, highlightthickness=1, padx=36, pady=28)
        card.place(relx=0.5, rely=0.45, anchor='center')
        tk.Label(card, text='AGFO Vault', bg=PANEL, fg=FG, font=('Segoe UI', 20, 'bold')).pack()
        self.setup_mode = not core.Vault.exists()
        tk.Label(card, text='Yeni kasa — PIN belirleyin' if self.setup_mode else 'PIN',
                 bg=PANEL, fg=MUTED, font=('Segoe UI', 10)).pack(pady=(2, 14))
        vc = (self.root.register(lambda P: P == '' or (P.isdigit() and len(P) <= core.PIN_MAX)), '%P')
        self.pin1 = tk.StringVar()
        self.pin2 = tk.StringVar()
        e1 = ttk.Entry(card, textvariable=self.pin1, show='●', width=16, justify='center',
                       font=('Segoe UI', 16), validate='key', validatecommand=vc)
        e1.pack(ipady=3)
        self.pin_entry = e1
        if self.setup_mode:
            tk.Label(card, text='PIN tekrar', bg=PANEL, fg=MUTED, font=UI).pack(pady=(10, 2))
            e2 = ttk.Entry(card, textvariable=self.pin2, show='●', width=16, justify='center',
                           font=('Segoe UI', 16), validate='key', validatecommand=vc)
            e2.pack(ipady=3)
            e2.bind('<Return>', lambda e: self.unlock())
            e1.bind('<Return>', lambda e: e2.focus_set())
        else:
            e1.bind('<Return>', lambda e: self.unlock())
        self.unlock_btn = ttk.Button(card, text='Kasa oluştur' if self.setup_mode else 'Aç',
                                     style='Accent.TButton', command=self.unlock)
        self.unlock_btn.pack(fill='x', pady=(16, 4))
        self.lock_msg = tk.Label(card, text='', bg=PANEL, fg=DANGER, font=UI, wraplength=300, justify='center')
        self.lock_msg.pack(pady=(6, 0))
        tk.Label(f, text='v' + VERSION, bg=BG, fg=MUTED, font=('Segoe UI', 8)).place(relx=1.0, rely=1.0, anchor='se', x=-8, y=-6)
        if self.setup_mode:
            tk.Label(card, text='%d–%d hane' % (core.PIN_MIN, core.PIN_MAX), bg=PANEL, fg=MUTED,
                     font=('Segoe UI', 9)).pack()
        self._update_lockout_label()
        self.root.after(60, e1.focus_force)

    def _update_lockout_label(self):
        if self.lockf is None or self.busy:
            return
        left = core.lockout_remaining()
        if left > 0:
            self.lock_msg.configure(text='Çok fazla hatalı deneme. %d sn bekleyin.' % left, fg=WARN)
            self.unlock_btn.state(['disabled'])
        else:
            if str(self.lock_msg.cget('fg')) == WARN:
                self.lock_msg.configure(text='')
            self.unlock_btn.state(['!disabled'])

    def unlock(self):
        if self.busy or core.lockout_remaining() > 0:
            return
        pin = self.pin1.get()
        if self.setup_mode:
            err = core.pin_problem(pin)
            if not err and pin != self.pin2.get():
                err = 'PIN\'ler aynı değil.'
            if err:
                self.lock_msg.configure(text=err, fg=DANGER)
                return
        elif not pin:
            return
        self.busy = True
        self.unlock_btn.state(['disabled'])
        self.lock_msg.configure(text='Açılıyor…', fg=MUTED)
        setup = self.setup_mode

        def fn(post):
            try:
                v = core.Vault.create(pin) if setup else core.Vault.open(pin)
                post(lambda: self._unlocked(v))
            except core.BadPin:
                post(self._bad_pin)
            except Exception as e:
                msg = str(e) or e.__class__.__name__
                post(lambda: self._unlock_error(msg))
        self.run_bg(fn)

    def _bad_pin(self):
        self.busy = False
        fails = core.register_fail()
        self.pin1.set('')
        delay = core.lockout_delay(fails)
        self.lock_msg.configure(text='Hatalı PIN.' + (' (%d)' % fails if fails > 1 else ''), fg=DANGER)
        if delay:
            self._update_lockout_label()
        else:
            self.unlock_btn.state(['!disabled'])
        self.pin_entry.focus_set()

    def _unlock_error(self, msg):
        self.busy = False
        self.unlock_btn.state(['!disabled'])
        self.lock_msg.configure(text=msg, fg=DANGER)

    def _unlocked(self, vault):
        self.busy = False
        core.reset_fails()
        self.vault = vault
        self.hidden = bool(self.cfg.get('hide_content'))
        self.last_activity = time.monotonic()
        self.build_main()
        if not vault.bound and IS_WIN:
            self.set_status('Uyarı: kasa Windows hesabına bağlı değil.', WARN)
        if FROZEN and self.cfg.get('auto_update_check', True):
            self.gh_check(force=False)
        if self.hk_target and time.monotonic() - self.hk_time < 90:
            hw, self.hk_target = self.hk_target, 0
            if win.window_alive(hw) or not IS_WIN:
                self.root.after(150, lambda: self.open_picker(hw))
        elif self.cfg.get('autotype') and self.hk is not None and not self.hk.ok and IS_WIN:
            self.set_status('Ctrl+Alt+V kısayolu başka bir uygulamada kullanımda.', WARN)
        self.hk_target = 0

    def lock(self):
        if self.vault is None:
            return
        self.flush_save()
        self._clear_clip_now()
        self.close_picker()
        try:
            self.vault.lock()
        finally:
            self.vault = None
            self.current_id = None
            self.dirty = False
        self.show_lock()

    # ---- ana ekran
    def build_main(self):
        self._clear_root()
        m = self.main = tk.Frame(self.root, bg=BG)
        m.pack(fill='both', expand=True)

        bar = tk.Frame(m, bg=BG, padx=8, pady=6)
        bar.pack(fill='x')
        for text, cmd in (('Yeni', self.new_entry), ('Dosya ekle', self.add_files), ('Tarayıcı CSV', self.import_browser_csv),
                          ('Panodan', self.from_clipboard), ('Kopyala', self.copy_all), ('Sil', self.delete_selected)):
            ttk.Button(bar, text=text, style='Tool.TButton', command=cmd).pack(side='left', padx=(0, 2))
        self.run_btn = ttk.Button(bar, text='Çalıştır', style='Tool.TButton', command=self.run_selected)
        self.run_btn.pack(side='left', padx=(10, 2))
        self.hide_btn = ttk.Button(bar, text='', style='Tool.TButton', command=self.toggle_hidden)
        self.hide_btn.pack(side='left', padx=(10, 2))
        ttk.Button(bar, text='Kilitle', style='Accent.TButton', command=self.lock).pack(side='right')
        ttk.Button(bar, text='Ayarlar', style='Tool.TButton', command=self.open_settings).pack(side='right', padx=(0, 6))

        tk.Frame(m, bg=BORDER, height=1).pack(fill='x')
        pw = self.paned = ttk.PanedWindow(m, orient='horizontal')
        pw.pack(fill='both', expand=True)

        left = tk.Frame(pw, bg=PANEL)
        sf = tk.Frame(left, bg=PANEL, padx=8, pady=8)
        sf.pack(fill='x')
        self.q_var = tk.StringVar()
        self.search = ttk.Entry(sf, textvariable=self.q_var, font=UI)
        self.search.pack(fill='x')
        self._placeholder(self.search, self.q_var, 'Ara')
        self.q_var.trace_add('write', lambda *a: self.refresh_tree())
        tf = tk.Frame(left, bg=PANEL)
        tf.pack(fill='both', expand=True)
        self.tree = ttk.Treeview(tf, show='tree', selectmode='browse')
        ys = ttk.Scrollbar(tf, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=ys.set)
        self.tree.pack(side='left', fill='both', expand=True)
        ys.pack(side='right', fill='y')
        self.tree.tag_configure('cat', font=('Segoe UI', 10, 'bold'), foreground=MUTED)
        self.tree.bind('<<TreeviewSelect>>', self.on_select)
        self.tree.bind('<Button-3>', self.tree_menu)
        self.tree.bind('<F2>', lambda e: self.rename_selected())
        self.tree.bind('<Delete>', lambda e: self.delete_selected())
        self.tree.bind('<Double-1>', self._tree_double)

        right = tk.Frame(pw, bg=PANEL)
        head = tk.Frame(right, bg=PANEL, padx=14, pady=10)
        head.pack(fill='x')
        self.title_var = tk.StringVar()
        self.meta_var = tk.StringVar()
        tk.Label(head, textvariable=self.title_var, bg=PANEL, fg=FG, font=('Segoe UI', 14, 'bold'), anchor='w').pack(fill='x')
        tk.Label(head, textvariable=self.meta_var, bg=PANEL, fg=MUTED, font=('Segoe UI', 9), anchor='w').pack(fill='x')
        tk.Frame(right, bg=BORDER, height=1).pack(fill='x')
        xf = tk.Frame(right, bg=PANEL)
        xf.pack(fill='both', expand=True)
        self.text = tk.Text(xf, wrap='none', font=MONO, bg=PANEL, fg=FG, insertbackground=FG, relief='flat',
                            padx=12, pady=10, undo=True, borderwidth=0, selectbackground=SEL, selectforeground=FG)
        tys = ttk.Scrollbar(xf, orient='vertical', command=self.text.yview)
        txs = ttk.Scrollbar(xf, orient='horizontal', command=self.text.xview)
        self.text.configure(yscrollcommand=tys.set, xscrollcommand=txs.set)
        tys.pack(side='right', fill='y')
        txs.pack(side='bottom', fill='x')
        self.text.pack(side='left', fill='both', expand=True)
        self.text.bind('<<Modified>>', self.on_modified)
        self.text.bind('<Button-3>', self.text_menu)
        self.text.bind('<Double-1>', self._text_double)
        self.empty = tk.Label(xf, text='Dosyaları buraya sürükleyin', bg=PANEL, fg=MUTED, font=('Segoe UI', 13))

        pw.add(left, weight=0)
        pw.add(right, weight=1)
        self.root.after(30, lambda: self._set_sash(int(self.cfg.get('sash') or 300)))

        sb = tk.Frame(m, bg=BG, padx=10, pady=3)
        sb.pack(fill='x')
        self.status_var = tk.StringVar()
        self.status_lbl = tk.Label(sb, textvariable=self.status_var, bg=BG, fg=MUTED, font=('Segoe UI', 9), anchor='w')
        self.status_lbl.pack(side='left', fill='x', expand=True)
        self.upd_lbl = tk.Label(sb, text='', bg=BG, fg=ACCENT, font=('Segoe UI', 9, 'bold'), cursor='hand2')
        self.upd_lbl.bind('<Button-1>', lambda e: self.gh_update())
        tk.Label(sb, text=('Yönetici · ' if self.elevated else '') + 'v' + VERSION, bg=BG,
                 fg=WARN if self.elevated else MUTED, font=('Segoe UI', 8)).pack(side='right')

        for seq, fn in (('<Control-n>', self.new_entry), ('<Control-o>', self.add_files), ('<Control-l>', self.lock),
                        ('<Control-s>', self.save_now), ('<Control-h>', self.toggle_hidden),
                        ('<Control-f>', lambda: self.main is not None and self.search.focus_set()), ('<Control-Shift-C>', self.copy_all)):
            m.bind_all(seq, lambda e, f=fn: (f(), 'break')[1])
            self.text.bind(seq, lambda e, f=fn: (f(), 'break')[1])   # Text sinif kisayollarini (Ctrl+H/O/F) ezer

        if self.dnd:
            for w in (self.root, m, self.tree, self.text, self.empty, right, left):
                try:
                    w.drop_target_register(DND_FILES)
                    w.dnd_bind('<<Drop>>', self.on_drop)
                except Exception:
                    pass
        self._sync_hide_btn()
        self.refresh_tree()
        first = self._first_entry_id()
        if first:
            self.select(first)
        else:
            self.show_entry(None)
        self.set_status('%d kayıt' % len(self.vault.entries))

    def _set_sash(self, x):
        try:
            self.paned.sashpos(0, max(180, min(x, self.root.winfo_width() - 300)))
        except tk.TclError:
            pass

    def _placeholder(self, entry, var, text):
        def show(_e=None):
            if not var.get() and self.root.focus_get() is not entry:
                entry._ph = True
                entry.configure(foreground=MUTED)
                entry.delete(0, 'end')
                entry.insert(0, text)

        def hide(_e=None):
            if getattr(entry, '_ph', False):
                entry.delete(0, 'end')
                entry._ph = False
                entry.configure(foreground=FG)
        entry._ph = False
        entry.bind('<FocusIn>', hide, add='+')
        entry.bind('<FocusOut>', show, add='+')
        self._ph_text = text
        self.root.after(50, show)

    def query(self) -> str:
        if getattr(self.search, '_ph', False):
            return ''
        return self.q_var.get()

    def set_status(self, text, color=MUTED):
        if self.main is not None:
            self.status_var.set(text)
            self.status_lbl.configure(fg=color)

    # ---- liste
    def _first_entry_id(self):
        for cat in self.tree.get_children(''):
            kids = self.tree.get_children(cat)
            if kids:
                return kids[0]
        return None

    def refresh_tree(self, select=None):
        if self.main is None or self.vault is None:
            return
        q = self.query()
        sel = select or self.current_id
        open_state = {iid: self.tree.item(iid, 'open') for iid in self.tree.get_children('')}
        self.tree.delete(*self.tree.get_children(''))
        items = self.vault.search(q)
        by_cat = {}
        for e in items:
            by_cat.setdefault(e.get('category') or core.DEFAULT_CATEGORY, []).append(e)
        cats = sorted(by_cat, key=lambda c: (c != core.DEFAULT_CATEGORY, c.casefold()))
        for c in cats:
            iid = 'cat::' + c
            is_open = True if q else open_state.get(iid, True)
            self.tree.insert('', 'end', iid=iid, text='%s  (%d)' % (c, len(by_cat[c])), open=is_open, tags=('cat',))
            for e in sorted(by_cat[c], key=lambda x: x['name'].casefold()):
                self.tree.insert(iid, 'end', iid=e['id'], text=e['name'])
        if sel and self.tree.exists(sel):
            self.tree.see(sel)
            if self.tree.selection() != (sel,):
                self.tree.selection_set(sel)
        self._toggle_empty()

    def _toggle_empty(self):
        if not self.vault.entries:
            self.empty.place(relx=0.5, rely=0.42, anchor='center')
        else:
            self.empty.place_forget()

    def select(self, eid):
        if eid and self.tree.exists(eid):
            parent = self.tree.parent(eid)
            if parent:
                self.tree.item(parent, open=True)
            self.tree.selection_set(eid)
            self.tree.see(eid)
            self.tree.focus(eid)

    def selected(self):
        sel = self.tree.selection()
        return sel[0] if sel else None

    def on_select(self, _e=None):
        iid = self.selected()
        if not iid or iid.startswith('cat::'):
            return
        if iid == self.current_id:
            return
        self.flush_save()
        self.show_entry(iid)

    def _tree_double(self, e):
        iid = self.tree.identify_row(e.y)
        if iid and not iid.startswith('cat::'):
            self.copy_all()
            return 'break'

    def show_entry(self, eid):
        self.current_id = eid
        e = self.vault.get(eid) if eid else None
        self.loading = True
        self.text.configure(state='normal')
        self.text.delete('1.0', 'end')
        if e is None:
            self.title_var.set('')
            self.meta_var.set('')
            self.text.configure(state='disabled')
        else:
            self.title_var.set(e['name'])
            self.meta_var.set('%s  ·  %s' % (e.get('category') or core.DEFAULT_CATEGORY,
                                             (e.get('updated') or '').replace('T', ' ')[:16]))
            if self.hidden:
                self.text.insert('1.0', core.mask_text(e.get('content', '')))
                self.text.configure(state='disabled')
            else:
                self.text.insert('1.0', e.get('content', ''))
                self.text.edit_reset()
        self.text.edit_modified(False)
        self.loading = False
        self.dirty = False
        self._sync_run_btn(e)

    def _sync_run_btn(self, entry):
        ext = core.runnable_ext(entry) if entry else None
        if ext:
            self.run_btn.configure(text='Çalıştır (%s)' % core.RUNNABLE_EXT[ext])
            self.run_btn.state(['!disabled'])
        else:
            self.run_btn.configure(text='Çalıştır')
            self.run_btn.state(['disabled'])

    # ---- duzenleme / kaydetme
    def on_modified(self, _e=None):
        if not self.text.edit_modified():
            return
        self.text.edit_modified(False)
        if self.loading or self.hidden or not self.current_id or self.vault is None:
            return
        self.dirty = True
        self.set_status('Kaydediliyor…')
        if self.save_job:
            self.root.after_cancel(self.save_job)
        self.save_job = self.root.after(900, self.save_now)

    def flush_save(self):
        if self.save_job:
            self.root.after_cancel(self.save_job)
            self.save_job = None
        if self.dirty:
            self.save_now()

    def save_now(self):
        self.save_job = None
        if self.vault is None:
            return
        try:
            if self.dirty and self.current_id and not self.hidden:
                content = self.text.get('1.0', 'end-1c')
                e = self.vault.update(self.current_id, content=content)
                self.meta_var.set('%s  ·  %s' % (e.get('category'), e.get('updated', '').replace('T', ' ')[:16]))
            self.vault.save()
            self.dirty = False
            self.set_status('Kaydedildi  ·  %s' % time.strftime('%H:%M:%S'), OK_C)
        except Exception as ex:
            self.set_status('Kaydedilemedi: %s' % ex, DANGER)
            messagebox.showerror(TITLE, 'Kaydedilemedi:\n%s' % ex, parent=self.root)

    def commit(self, select=None, status=None):
        """Yapisal degisiklik (ekle/sil/tasi) sonrasi: kaydet + listeyi yenile."""
        try:
            self.vault.save()
        except Exception as ex:
            messagebox.showerror(TITLE, 'Kaydedilemedi:\n%s' % ex, parent=self.root)
            return
        self.refresh_tree(select=select)
        if select:
            self.select(select)
            self.show_entry(select)
        elif self.current_id and not self.vault.get(self.current_id):
            first = self._first_entry_id()
            if first:
                self.select(first)
                self.show_entry(first)
            else:
                self.show_entry(None)
        if status:
            self.set_status(status, OK_C)

    def toggle_hidden(self):
        if self.vault is None:
            return
        self.flush_save()
        self.hidden = not self.hidden
        self._sync_hide_btn()
        self.show_entry(self.current_id)

    def _sync_hide_btn(self):
        self.hide_btn.configure(text='Göster' if self.hidden else 'Gizle')

    def current_category(self):
        iid = self.selected()
        if iid and iid.startswith('cat::'):
            return iid[5:]
        e = self.vault.get(self.current_id) if self.current_id else None
        return (e or {}).get('category') or core.DEFAULT_CATEGORY

    # ---- kayit islemleri
    def new_entry(self):
        if self.vault is None:
            return
        self.flush_save()
        d = FieldsDialog(self.root, 'Yeni kayıt', [
            ('name', 'Ad', 'text', '', None),
            ('cat', 'Kategori', 'combo', self.current_category(), self.vault.categories() or [core.DEFAULT_CATEGORY]),
        ], ok_text='Oluştur', validate=lambda v: None if v['name'].strip() else 'Ad gerekli.')
        if not d.result:
            return
        e = self.vault.add(d.result['name'], '', d.result['cat'])
        if self.hidden:
            self.hidden = False
            self._sync_hide_btn()
        self.commit(select=e['id'], status='Oluşturuldu: %s' % e['name'])
        self.text.focus_set()

    def from_clipboard(self):
        if self.vault is None:
            return
        try:
            content = self.root.clipboard_get()
        except tk.TclError:
            content = ''
        if not content.strip():
            messagebox.showinfo(TITLE, 'Pano boş.', parent=self.root)
            return
        d = FieldsDialog(self.root, 'Panodan ekle', [
            ('name', 'Ad', 'text', 'Pano ' + time.strftime('%Y-%m-%d %H.%M'), None),
            ('cat', 'Kategori', 'combo', self.current_category(), self.vault.categories() or [core.DEFAULT_CATEGORY]),
        ], ok_text='Ekle', validate=lambda v: None if v['name'].strip() else 'Ad gerekli.')
        if not d.result:
            return
        e = self.vault.add(d.result['name'], content.replace('\r\n', '\n'), d.result['cat'], 'clipboard')
        self.commit(select=e['id'], status='Panodan eklendi.')
        if self.clip_value is None:
            self.root.after(200, self._offer_clear_clipboard)

    def _offer_clear_clipboard(self):
        if messagebox.askyesno(TITLE, 'Pano temizlensin mi?', parent=self.root):
            win_clear_clipboard() if IS_WIN else self.root.clipboard_clear()

    def rename_selected(self):
        iid = self.selected()
        if not iid or self.vault is None:
            return
        if iid.startswith('cat::'):
            old = iid[5:]
            d = FieldsDialog(self.root, 'Kategoriyi yeniden adlandır', [('name', 'Kategori', 'text', old, None)],
                             validate=lambda v: None if v['name'].strip() else 'Ad gerekli.')
            if d.result and d.result['name'].strip() != old:
                self.flush_save()
                self.vault.rename_category(old, d.result['name'])
                self.commit(select=self.current_id)
            return
        e = self.vault.get(iid)
        d = FieldsDialog(self.root, 'Yeniden adlandır', [('name', 'Ad', 'text', e['name'], None)],
                         validate=lambda v: None if v['name'].strip() else 'Ad gerekli.')
        if d.result:
            self.flush_save()
            self.vault.update(iid, name=d.result['name'])
            self.commit(select=iid)

    def move_selected(self):
        iid = self.selected()
        if not iid or iid.startswith('cat::') or self.vault is None:
            return
        e = self.vault.get(iid)
        d = FieldsDialog(self.root, 'Kategori', [('cat', 'Kategori', 'combo', e.get('category'), self.vault.categories())],
                         validate=lambda v: None if v['cat'].strip() else 'Kategori gerekli.')
        if d.result:
            self.flush_save()
            self.vault.update(iid, category=d.result['cat'])
            self.commit(select=iid)

    def delete_selected(self):
        iid = self.selected()
        if not iid or self.vault is None:
            return
        if iid.startswith('cat::'):
            cat = iid[5:]
            ids = [e['id'] for e in self.vault.entries if (e.get('category') or core.DEFAULT_CATEGORY) == cat]
            if not ids or not messagebox.askyesno(TITLE, '"%s" kategorisindeki %d kayıt silinsin mi?\n\nBu işlem geri alınamaz.'
                                                  % (cat, len(ids)), icon='warning', parent=self.root):
                return
            self.flush_save()
            for i in ids:
                self.vault.delete(i)
            self.commit(status='%d kayıt silindi.' % len(ids))
            return
        e = self.vault.get(iid)
        if not messagebox.askyesno(TITLE, '"%s" silinsin mi?\n\nBu işlem geri alınamaz.' % e['name'],
                                   icon='warning', parent=self.root):
            return
        self.dirty = False
        self.vault.delete(iid)
        self.commit(status='Silindi: %s' % e['name'])

    def run_selected(self):
        iid = self.selected() or self.current_id
        if not iid or iid.startswith('cat::') or self.vault is None:
            return
        self.flush_save()
        e = self.vault.get(iid)
        if not e:
            return
        ext = core.runnable_ext(e)
        if not ext:
            messagebox.showinfo(TITLE, 'Bu kayıt çalıştırılabilir bir betik değil (.py / .ps1 / .bat / .cmd).', parent=self.root)
            return
        if not core.IS_WIN:
            messagebox.showinfo(TITLE, 'Betik çalıştırma yalnızca Windows\'ta kullanılabilir.', parent=self.root)
            return
        if ext in ('.py', '.pyw') and not core.find_python():
            messagebox.showerror(TITLE, 'Python bulunamadı. python.org\'dan kurup tekrar deneyin.', parent=self.root)
            return
        if not messagebox.askyesno(TITLE, '"%s" betiği %s ile çalıştırılacak.\n\n'
                                   'İçerik geçici bir dosyaya yazılıp çalıştırılacak, sonra güvenli silinecek. '
                                   'Betiğin ne yaptığından emin ol. Devam edilsin mi?%s'
                                   % (e['name'], core.RUNNABLE_EXT[ext],
                                      '\n\nDikkat: Vault yönetici modunda; betik de YÖNETİCİ yetkisiyle çalışır.'
                                      if self.elevated else ''), icon='warning', parent=self.root):
            return
        try:
            script = core.write_run_script(e, ext)
            argv = core.run_argv(ext, script)
        except Exception as ex:
            messagebox.showerror(TITLE, 'Çalıştırılamadı: %s' % ex, parent=self.root)
            return
        try:
            proc = subprocess.Popen(argv, cwd=str(core.run_dir()), env=core.run_scrub_env(),
                                    creationflags=0x00000010)      # CREATE_NEW_CONSOLE
        except Exception as ex:
            core.secure_delete(script)
            messagebox.showerror(TITLE, 'Başlatılamadı: %s' % ex, parent=self.root)
            return
        self.set_status('Çalıştırılıyor: %s' % e['name'], ACCENT)
        threading.Thread(target=self._reap_run, args=(proc, script), daemon=True).start()

    def _reap_run(self, proc, script):
        try:
            proc.wait()
        except Exception:
            pass
        finally:
            core.secure_delete(script)

    def export_selected(self):
        iid = self.selected()
        if not iid or iid.startswith('cat::'):
            return
        self.flush_save()
        e = self.vault.get(iid)
        if not messagebox.askyesno(TITLE, 'İçerik şifresiz bir metin dosyası olarak kaydedilecek. Devam edilsin mi?',
                                   icon='warning', parent=self.root):
            return
        name = e['name'] if '.' in e['name'] else e['name'] + '.txt'
        path = filedialog.asksaveasfilename(parent=self.root, initialfile=name, defaultextension='.txt',
                                            filetypes=[('Metin', '*.txt'), ('Tümü', '*.*')])
        if not path:
            return
        try:
            with open(path, 'w', encoding='utf-8', newline='\r\n' if IS_WIN else '\n') as f:
                f.write(e.get('content', ''))
            self.set_status('Dışa aktarıldı: %s' % path, OK_C)
        except OSError as ex:
            messagebox.showerror(TITLE, str(ex), parent=self.root)

    # ---- menuler
    def tree_menu(self, e):
        iid = self.tree.identify_row(e.y)
        if iid:
            self.tree.selection_set(iid)
            self.tree.focus(iid)
        menu = tk.Menu(self.root, tearoff=0)
        if iid and iid.startswith('cat::'):
            menu.add_command(label='Yeniden adlandır', command=self.rename_selected)
            menu.add_command(label='Bu kategoriye yeni kayıt', command=self.new_entry)
            menu.add_separator()
            menu.add_command(label='Kategoriyi sil', command=self.delete_selected)
        elif iid:
            menu.add_command(label='Tümünü kopyala', command=self.copy_all)
            ext = core.runnable_ext(self.vault.get(iid) or {})
            if ext:
                menu.add_command(label='Çalıştır (%s)' % core.RUNNABLE_EXT[ext], command=self.run_selected)
            menu.add_command(label='Yeniden adlandır', command=self.rename_selected)
            menu.add_command(label='Kategori değiştir', command=self.move_selected)
            menu.add_command(label='Dosyaya aktar', command=self.export_selected)
            menu.add_separator()
            menu.add_command(label='Sil', command=self.delete_selected)
        else:
            menu.add_command(label='Yeni kayıt', command=self.new_entry)
            menu.add_command(label='Dosya ekle', command=self.add_files)
        menu.tk_popup(e.x_root, e.y_root)

    def _line_at(self, index):
        return self.text.get(index + ' linestart', index + ' lineend')

    def _real_line(self, index):
        """Gizli modda ekrandaki satira karsilik gelen gercek satir."""
        e = self.vault.get(self.current_id) if self.current_id else None
        if not e:
            return ''
        lineno = int(self.text.index(index).split('.')[0]) - 1
        lines = e.get('content', '').split('\n')
        return lines[lineno] if 0 <= lineno < len(lines) else ''

    def text_menu(self, ev):
        if not self.current_id:
            return
        idx = self.text.index('@%d,%d' % (ev.x, ev.y))
        line = self._real_line(idx)
        menu = tk.Menu(self.root, tearoff=0)
        val = core.line_value(line)
        menu.add_command(label='Değeri kopyala', command=lambda: self.copy_secret(val, 'Değer'),
                         state='normal' if val else 'disabled')
        menu.add_command(label='Satırı kopyala', command=lambda: self.copy_secret(line.strip(), 'Satır'),
                         state='normal' if line.strip() else 'disabled')
        if not self.hidden:
            try:
                sel = self.text.get('sel.first', 'sel.last')
            except tk.TclError:
                sel = ''
            menu.add_command(label='Seçimi kopyala', command=lambda: self.copy_secret(sel, 'Seçim'),
                             state='normal' if sel else 'disabled')
        menu.add_command(label='Tümünü kopyala', command=self.copy_all)
        menu.tk_popup(ev.x_root, ev.y_root)

    def _text_double(self, ev):
        if not self.hidden or not self.current_id:
            return None
        idx = self.text.index('@%d,%d' % (ev.x, ev.y))
        val = core.line_value(self._real_line(idx))
        if val:
            self.copy_secret(val, 'Değer')
        return 'break'

    # ---- pano
    def copy_all(self):
        if self.vault is None or not self.current_id:
            return
        self.flush_save()
        e = self.vault.get(self.current_id)
        if e:
            self.copy_secret(e.get('content', ''), 'İçerik')

    def copy_secret(self, value, what='Değer'):
        if not value:
            return
        if not win_set_clipboard(value):
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
        self.clip_value = value
        secs = int(self.cfg.get('clipboard_clear_s') or 0)
        if self.clip_job:
            self.root.after_cancel(self.clip_job)
            self.clip_job = None
        if secs > 0:
            self.clip_job = self.root.after(secs * 1000, self._clear_clip_if_ours)
            self.set_status('%s kopyalandı · %d sn sonra panodan silinecek' % (what, secs), OK_C)
        else:
            self.set_status('%s kopyalandı' % what, OK_C)

    def _clear_clip_if_ours(self):
        self.clip_job = None
        if self.clip_value is None:
            return
        try:
            cur = self.root.clipboard_get()
        except tk.TclError:
            cur = None
        if cur == self.clip_value or (cur is not None and cur.replace('\r\n', '\n') == self.clip_value):
            if IS_WIN:
                win_clear_clipboard()
            else:
                self.root.clipboard_clear()
            self.set_status('Pano temizlendi.')
        self.clip_value = None

    def _clear_clip_now(self):
        if self.clip_job:
            self.root.after_cancel(self.clip_job)
            self.clip_job = None
        self._clear_clip_if_ours()

    # ---- ice aktarma
    def add_files(self):
        if self.vault is None:
            return
        paths = filedialog.askopenfilenames(parent=self.root, title='Dosya ekle',
                                            filetypes=[('Metin dosyaları', '*.txt *.env *.json *.ini *.conf *.cfg *.md *.pem *.key *.yml *.yaml'),
                                                       ('Tümü', '*.*')])
        if paths:
            self.import_paths(list(paths), self.current_category())

    def import_browser_csv(self):
        if self.vault is None:
            return
        messagebox.showinfo(TITLE, 'Edge: Ayarlar → Profiller → Parolalar → ⋯ → "Parolaları dışa aktar" ile CSV alın.\n'
                            'Chrome de aynı şekilde CSV verir.\n\nSonra o CSV dosyasını seçin.', parent=self.root)
        path = filedialog.askopenfilename(parent=self.root, title='Tarayıcı parola CSV\'si',
                                          filetypes=[('CSV', '*.csv'), ('Tümü', '*.*')])
        if path:
            self._import_csv_file(pathlib.Path(path))

    def _import_csv_file(self, path, category='Edge'):
        self.flush_save()
        text, err = core.read_text_file(path)
        if err:
            messagebox.showerror(TITLE, 'CSV okunamadı: %s' % err, parent=self.root)
            return
        try:
            rows = core.parse_password_csv(text)
        except Exception as e:
            messagebox.showerror(TITLE, 'CSV çözümlenemedi: %s' % e, parent=self.root)
            return
        if not rows:
            messagebox.showwarning(TITLE, 'Bu dosyada tanınan parola sütunu (url/username/password) bulunamadı.', parent=self.root)
            return
        if not messagebox.askyesno(TITLE, '%d parola kaydı "%s" kategorisine aktarılacak. Devam edilsin mi?'
                                   % (len(rows), category), parent=self.root):
            return
        last = None
        for rec in rows:
            e = self.vault.add(rec['name'], core.credential_text(rec), category, str(path))
            last = e['id']
        self.commit(select=last, status='%d parola içe aktarıldı.' % len(rows))
        if messagebox.askyesno(TITLE, 'Diskteki şifresiz CSV silinsin mi?\n\n%s' % path, icon='warning', parent=self.root):
            if core.secure_delete(path):
                self.set_status('%d parola aktarıldı, CSV silindi.' % len(rows), OK_C)
            else:
                messagebox.showwarning(TITLE, 'CSV silinemedi; lütfen elle silin.', parent=self.root)

    def on_drop(self, event):
        if self.vault is None:
            self.root.after(10, lambda: messagebox.showinfo(TITLE, 'Önce kasayı açın.', parent=self.root))
            return getattr(event, 'action', 'copy')
        try:
            paths = list(self.root.tk.splitlist(event.data))
        except tk.TclError:
            paths = [event.data]
        category = None
        if event.widget is self.tree:
            row = self.tree.identify_row(event.y_root - self.tree.winfo_rooty())
            if row:
                category = row[5:] if row.startswith('cat::') else (self.vault.get(row) or {}).get('category')
        self.root.after(10, lambda: self.import_paths(paths, category))
        return getattr(event, 'action', 'copy')

    def import_paths(self, paths, category=None):
        self.flush_save()
        files = core.collect_files(paths)
        csvs = [fp for fp, _ in files if fp.suffix.lower() == '.csv']
        if len(files) == 1 and csvs:
            text, err = core.read_text_file(csvs[0])
            if not err and core.parse_password_csv(text):
                if messagebox.askyesno(TITLE, 'Bu bir tarayıcı parola CSV\'si gibi görünüyor.\n'
                                       'Parolalar tek tek kayıt olarak aktarılsın mı?\n'
                                       '(Hayır: tüm CSV tek kayıt olarak eklenir)', parent=self.root):
                    self._import_csv_file(csvs[0], category or 'Edge')
                    return
        added, skipped, sources = [], [], []
        for fp, cat_hint in files:
            text, err = core.read_text_file(fp)
            if err:
                skipped.append('%s — %s' % (fp.name, err))
                continue
            cat = category or cat_hint or core.DEFAULT_CATEGORY
            e = self.vault.add(core.entry_name_for(fp), text, cat, str(fp))
            added.append(e)
            sources.append(fp)
        if not added:
            msg = 'Eklenecek metin dosyası bulunamadı.'
            if skipped:
                msg += '\n\n' + '\n'.join(skipped[:15])
            messagebox.showwarning(TITLE, msg, parent=self.root)
            return
        self.commit(select=added[-1]['id'], status='%d dosya eklendi.' % len(added))
        msg = '%d dosya kasaya eklendi.' % len(added)
        if skipped:
            msg += '\n\nAtlanan (%d):\n%s' % (len(skipped), '\n'.join(skipped[:10]))
        msg += '\n\nDiskteki şifresiz orijinaller silinsin mi?'
        if messagebox.askyesno(TITLE, msg, icon='question', parent=self.root):
            failed = [p for p in sources if not core.secure_delete(p)]
            if failed:
                messagebox.showwarning(TITLE, 'Silinemeyen dosyalar:\n' + '\n'.join(str(p) for p in failed[:15]),
                                       parent=self.root)
            else:
                self.set_status('%d dosya eklendi, orijinaller silindi.' % len(added), OK_C)

    # ---- ayarlar
    def open_settings(self):
        if self.vault is None:
            return
        self.flush_save()
        w = tk.Toplevel(self.root)
        w.title('Ayarlar')
        w.configure(bg=PANEL)
        w.transient(self.root)
        w.resizable(False, False)
        body = tk.Frame(w, bg=PANEL, padx=20, pady=16)
        body.pack(fill='both', expand=True)

        def row(r, label, widget):
            tk.Label(body, text=label, bg=PANEL, fg=FG, font=UI, anchor='w').grid(row=r, column=0, sticky='w', pady=5, padx=(0, 14))
            widget.grid(row=r, column=1, sticky='w', pady=5)

        v_lock = tk.IntVar(value=int(self.cfg.get('auto_lock_min') or 0))
        v_clip = tk.IntVar(value=int(self.cfg.get('clipboard_clear_s') or 0))
        v_min = tk.BooleanVar(value=bool(self.cfg.get('lock_on_minimize')))
        v_hide = tk.BooleanVar(value=bool(self.cfg.get('hide_content')))
        v_upd = tk.BooleanVar(value=bool(self.cfg.get('auto_update_check', True)))
        row(0, 'Otomatik kilit (dk, 0 = kapalı)', ttk.Spinbox(body, from_=0, to=240, textvariable=v_lock, width=6))
        row(1, 'Pano temizleme (sn, 0 = kapalı)', ttk.Spinbox(body, from_=0, to=600, textvariable=v_clip, width=6))
        row(2, 'Simge durumunda kilitle', ttk.Checkbutton(body, variable=v_min))
        row(3, 'İçerik gizli açılsın', ttk.Checkbutton(body, variable=v_hide))
        row(4, 'Güncellemeleri denetle', ttk.Checkbutton(body, variable=v_upd))
        v_adm = tk.BooleanVar(value=bool(self.cfg.get('run_as_admin', True)))
        v_at = tk.BooleanVar(value=bool(self.cfg.get('autotype', True)))
        v_ent = tk.BooleanVar(value=bool(self.cfg.get('autotype_enter', True)))
        row(5, 'Yönetici olarak aç', ttk.Checkbutton(body, variable=v_adm))
        row(6, 'Ctrl+Alt+V ile doldur', ttk.Checkbutton(body, variable=v_at))
        row(7, 'Doldurunca Enter bas', ttk.Checkbutton(body, variable=v_ent))
        tk.Label(body, text='Windows hesabına bağlı: %s' % ('Evet' if self.vault.bound else 'Hayır'),
                 bg=PANEL, fg=OK_C if self.vault.bound else WARN, font=('Segoe UI', 9)).grid(row=8, column=0, columnspan=2, sticky='w', pady=(8, 0))

        acts = tk.Frame(body, bg=PANEL)
        acts.grid(row=9, column=0, columnspan=2, sticky='ew', pady=(14, 0))
        for i, (t, c) in enumerate((('PIN değiştir', self.change_pin), ('Yedek al', self.backup_export),
                                    ('Yedekten yükle', self.backup_import), ('Güncelleme denetle', lambda: self.gh_check(True)),
                                    ('Veri klasörü', self.open_data_dir))):
            ttk.Button(acts, text=t, command=c).grid(row=i // 3, column=i % 3, sticky='ew', padx=(0, 6), pady=3)

        def save():
            try:
                self.cfg['auto_lock_min'] = max(0, min(240, int(v_lock.get())))
                self.cfg['clipboard_clear_s'] = max(0, min(600, int(v_clip.get())))
            except (tk.TclError, ValueError):
                pass
            self.cfg['lock_on_minimize'] = bool(v_min.get())
            self.cfg['hide_content'] = bool(v_hide.get())
            self.cfg['auto_update_check'] = bool(v_upd.get())
            was_admin = bool(self.cfg.get('run_as_admin', True))
            self.cfg['run_as_admin'] = bool(v_adm.get())
            self.cfg['autotype'] = bool(v_at.get())
            self.cfg['autotype_enter'] = bool(v_ent.get())
            core.save_settings(self.cfg)
            self.start_hotkey()
            w.destroy()
            if was_admin != self.cfg['run_as_admin']:
                messagebox.showinfo(TITLE, 'Yönetici modu bir sonraki açılışta uygulanır.', parent=self.root)
        bar = tk.Frame(w, bg=PANEL, padx=20)
        bar.pack(fill='x', pady=(0, 16))
        ttk.Button(bar, text='Kapat', command=w.destroy).pack(side='right')
        ttk.Button(bar, text='Kaydet', style='Accent.TButton', command=save).pack(side='right', padx=(0, 8))
        w.bind('<Escape>', lambda e: w.destroy())
        w.update_idletasks()
        w.geometry('+%d+%d' % (self.root.winfo_rootx() + 80, self.root.winfo_rooty() + 60))
        w.grab_set()

    # ---- otomatik doldurma
    def _allow_drop(self):
        try:
            self.root.update_idletasks()
            win.allow_drop(int(self.root.winfo_id()))
            win.allow_drop(int(self.root.wm_frame(), 16))
        except Exception:
            pass

    def start_hotkey(self):
        if self.hk is not None:
            self.hk.stop()
            self.hk = None
        if not (IS_WIN and self.cfg.get('autotype', True)):
            return
        hk = win.HotkeyListener(win.VK_V, win.MOD_CONTROL | win.MOD_ALT, self._hotkey_thread)
        hk.start()
        self.hk = hk

    def _hotkey_thread(self):
        hwnd = win.foreground_window()           # kisayol basildigi andaki pencere
        self.q.put(lambda: self.on_hotkey(hwnd))

    def _is_own_window(self, hwnd):
        return bool(hwnd) and win.window_pid(hwnd) == os.getpid()

    def on_hotkey(self, hwnd):
        if self._is_own_window(hwnd):
            if self.picker is not None:
                self.picker.lift()
                self.picker.focus_force()
            return
        if self.vault is None:
            self.hk_target, self.hk_time = hwnd, time.monotonic()
            self.root.deiconify()
            self.root.lift()
            win.force_foreground(int(self.root.wm_frame(), 16))
            return
        self.open_picker(hwnd)

    def close_picker(self):
        if self.picker is not None:
            try:
                self.picker.destroy()
            except tk.TclError:
                pass
            self.picker = None

    def open_picker(self, hwnd):
        if self.vault is None:
            return
        self.close_picker()
        title = win.window_title(hwnd) if hwnd else ''
        pk = tk.Toplevel(self.root)
        self.picker = pk
        pk.title('AGFO Vault · Doldur')
        pk.configure(bg=PANEL)
        pk.attributes('-topmost', True)
        pk.resizable(False, False)
        box = tk.Frame(pk, bg=PANEL, padx=14, pady=12)
        box.pack(fill='both', expand=True)
        tk.Label(box, text=('Hedef: ' + title[:60]) if title else 'Hedef: önceki pencere', bg=PANEL, fg=MUTED,
                 font=('Segoe UI', 9), anchor='w').pack(fill='x')
        qv = tk.StringVar()
        ent = ttk.Entry(box, textvariable=qv, width=44)
        ent.pack(fill='x', pady=(6, 6))
        lb = tk.Listbox(box, height=8, width=44, activestyle='none', exportselection=False, bd=0,
                        highlightthickness=1, highlightbackground=BORDER, selectbackground=SEL,
                        selectforeground=FG, font=UI)
        lb.pack(fill='both')
        shown = []

        def fill(*_a):
            needle = qv.get().strip().casefold()
            ranked = core.autotype_rank(title, [e for e in self.vault.entries if core.parse_credentials(e.get('content', '')).get('password')
                                                or core.parse_credentials(e.get('content', '')).get('username')])
            shown[:] = [e for e in ranked if not needle or needle in (e['name'] + ' ' + (e.get('category') or '')).casefold()]
            lb.delete(0, 'end')
            for e in shown:
                lb.insert('end', '%s  ·  %s' % (e['name'], e.get('category') or ''))
            if shown:
                lb.selection_set(0)
                lb.activate(0)

        def move(d):
            if not shown:
                return 'break'
            cur = lb.curselection()
            i = max(0, min(len(shown) - 1, (cur[0] if cur else 0) + d))
            lb.selection_clear(0, 'end')
            lb.selection_set(i)
            lb.see(i)
            return 'break'

        def pick(_e=None):
            cur = lb.curselection()
            if cur:
                self.pick_entry(shown[cur[0]], hwnd)
            return 'break'
        qv.trace_add('write', fill)
        fill()
        for w in (pk, ent, lb):
            w.bind('<Escape>', lambda e: (self.close_picker(), 'break')[1])
        ent.bind('<Down>', lambda e: move(1))
        ent.bind('<Up>', lambda e: move(-1))
        ent.bind('<Return>', pick)
        lb.bind('<Double-Button-1>', pick)
        lb.bind('<Return>', pick)
        pk.protocol('WM_DELETE_WINDOW', self.close_picker)
        pk.update_idletasks()
        sw, sh = pk.winfo_screenwidth(), pk.winfo_screenheight()
        pk.geometry('+%d+%d' % ((sw - pk.winfo_reqwidth()) // 2, sh // 4))
        try:
            win.force_foreground(int(pk.wm_frame(), 16))
        except Exception:
            pass
        pk.focus_force()
        ent.focus_set()
        self._activity()

    def pick_entry(self, entry, hwnd):
        creds = core.parse_credentials(entry.get('content', ''))
        seq = core.autotype_sequence(creds, bool(self.cfg.get('autotype_enter', True)))
        self.close_picker()
        if not seq:
            self.set_status('Kayıtta kullanıcı adı / şifre bulunamadı.', WARN)
            return
        name = entry['name']

        def fn(post):
            try:
                self._type_into(hwnd, seq)
                post(lambda: self.set_status('"%s" dolduruldu.' % name, OK_C))
            except Exception as ex:
                msg = str(ex)
                post(lambda: self.set_status('Doldurulamadı: %s' % msg, DANGER))
        self.run_bg(fn)

    def _type_into(self, hwnd, seq):
        """Hedef pencereyi one getirir, dogrular ve yazar. Yanlis pencereye asla yazmaz."""
        if not IS_WIN:
            raise OSError('Doldurma yalnızca Windows\'ta çalışır.')
        if not hwnd or not win.window_alive(hwnd):
            raise OSError('Hedef pencere kapanmış.')
        if not win.focus_window(hwnd):
            raise OSError('Hedef pencere öne getirilemedi.')
        win.wait_modifiers_released()
        time.sleep(0.12)
        if win.foreground_window() != hwnd:
            raise OSError('Hedef pencere odağı kaybetti.')
        win.run_sequence(seq, guard=lambda: win.foreground_window() == hwnd)

    def open_data_dir(self):
        try:
            if IS_WIN:
                os.startfile(str(core.data_dir()))  # type: ignore[attr-defined]
        except OSError as e:
            messagebox.showerror(TITLE, str(e), parent=self.root)

    def _parent(self):
        g = self.root.grab_current()
        return g if g is not None else self.root

    def change_pin(self):
        parent = self._parent()

        def check(v):
            if v['new'] != v['new2']:
                return 'Yeni PIN\'ler aynı değil.'
            return core.pin_problem(v['new'])
        d = FieldsDialog(parent, 'PIN değiştir', [('old', 'Mevcut PIN', 'pin', '', None),
                                                   ('new', 'Yeni PIN', 'pin', '', None),
                                                   ('new2', 'Yeni PIN tekrar', 'pin', '', None)],
                         ok_text='Değiştir', validate=check)
        if not d.result:
            return
        v = self.vault
        res = d.result
        self.set_status('PIN değiştiriliyor…')

        def fn(post):
            try:
                if not v.verify_pin(res['old']):
                    post(lambda: messagebox.showerror(TITLE, 'Mevcut PIN hatalı.', parent=self.root))
                    return
                v.change_pin(res['new'])
                post(lambda: (self.set_status('PIN değiştirildi.', OK_C),
                              messagebox.showinfo(TITLE, 'PIN değiştirildi.', parent=self.root)))
            except Exception as e:
                msg = str(e)
                post(lambda: messagebox.showerror(TITLE, msg, parent=self.root))
        self.run_bg(fn)

    def backup_export(self):
        parent = self._parent()

        def check(v):
            if len(v['p1']) < core.BACKUP_PASS_MIN:
                return 'En az %d karakter.' % core.BACKUP_PASS_MIN
            if v['p1'] != v['p2']:
                return 'Parolalar aynı değil.'
            return None
        d = FieldsDialog(parent, 'Yedek al', [('p1', 'Yedek parolası', 'password', '', None),
                                              ('p2', 'Parola tekrar', 'password', '', None)],
                         ok_text='Devam', validate=check)
        if not d.result:
            return
        path = filedialog.asksaveasfilename(parent=parent, title='Yedek al',
                                            initialfile='AGFO-Vault-Yedek-%s.agfovault' % time.strftime('%Y%m%d'),
                                            defaultextension='.agfovault',
                                            filetypes=[('AGFO Vault yedeği', '*.agfovault')])
        if not path:
            return
        v, pw = self.vault, d.result['p1']
        self.set_status('Yedek alınıyor…')

        def fn(post):
            try:
                v.export_backup(path, pw)
                post(lambda: (self.set_status('Yedek alındı.', OK_C),
                              messagebox.showinfo(TITLE, 'Yedek alındı:\n%s' % path, parent=self.root)))
            except Exception as e:
                msg = str(e)
                post(lambda: messagebox.showerror(TITLE, msg, parent=self.root))
        self.run_bg(fn)

    def backup_import(self):
        parent = self._parent()
        path = filedialog.askopenfilename(parent=parent, title='Yedekten yükle',
                                          filetypes=[('AGFO Vault yedeği', '*.agfovault'), ('Tümü', '*.*')])
        if not path:
            return
        d = FieldsDialog(parent, 'Yedekten yükle', [('p', 'Yedek parolası', 'password', '', None)], ok_text='Yükle')
        if not d.result:
            return
        pw = d.result['p']
        self.set_status('Yedek okunuyor…')

        def fn(post):
            try:
                entries = core.read_backup(path, pw)
                post(lambda: self._merge_backup(entries))
            except Exception as e:
                msg = str(e)
                post(lambda: messagebox.showerror(TITLE, msg, parent=self.root))
        self.run_bg(fn)

    def _merge_backup(self, entries):
        if self.vault is None:
            return
        self.flush_save()
        added, updated = self.vault.merge_entries(entries)
        self.commit(select=self.current_id, status='Yedek: %d eklendi, %d güncellendi.' % (added, updated))
        messagebox.showinfo(TITLE, 'Yedekten %d kayıt eklendi, %d kayıt güncellendi.' % (added, updated), parent=self.root)

    # ---- guncelleme (GitHub)
    def gh_check(self, force=True):
        def fn(post):
            res = upd.check(force=force)
            post(lambda: self._gh_checked(res, force))
        self.run_bg(fn)

    def _gh_checked(self, res, force):
        st = res.get('status')
        if st == 'update':
            self.gh_result = res
            if self.main is not None:
                self.upd_lbl.configure(text='Yeni sürüm: %s — güncelle' % res['version'])
                self.upd_lbl.pack(side='right', padx=(0, 12))
            if force:
                self.gh_update()
        elif force:
            msg = {'current': 'Güncelsiniz (%s).' % res.get('version', VERSION),
                   'none': 'Henüz yayınlanmış sürüm yok.',
                   'skipped': 'Sürüm %s atlandı.' % res.get('version', ''),
                   'error': 'Denetlenemedi: %s' % res.get('message', '')}.get(st, st)
            messagebox.showinfo('Güncelleme', msg, parent=self._parent())

    def gh_update(self):
        res = self.gh_result
        if not res or self.busy:
            return
        if not FROZEN:
            messagebox.showinfo('Güncelleme', 'Tek tıkla güncelleme yalnızca kurulu (EXE) sürümde çalışır.', parent=self.root)
            return
        if not messagebox.askyesno('Güncelleme', 'AGFO Vault %s → %s\n\nUygulama kapanıp yeni sürümle açılacak. Devam edilsin mi?'
                                   % (VERSION, res['version']), parent=self.root):
            return
        self.flush_save()
        self.busy = True
        self.set_status('Güncelleme indiriliyor…', ACCENT)

        def fn(post):
            try:
                new_exe = upd.download(res)
                proc = upd.apply_update(new_exe)
                time.sleep(2)
                if proc.poll() is not None:
                    raise OSError('Güncelleyici başlatılamadı (güvenlik yazılımı engellemiş olabilir).')
                post(self._gh_launched)
            except Exception as e:
                msg = str(e)
                post(lambda: self._gh_fail(msg))
        self.run_bg(fn)

    def _gh_launched(self):
        self.set_status('Yeni sürüm kuruluyor…', ACCENT)
        self.root.after(300, self.on_close)

    def _gh_fail(self, msg):
        self.busy = False
        self.set_status('Güncelleme başarısız.', DANGER)
        messagebox.showerror('Güncelleme', 'Güncelleme tamamlanamadı; kurulu sürüm değişmedi.\n\n%s' % msg, parent=self.root)

    # ---- kapanis
    def on_close(self):
        try:
            if self.vault is not None:
                self.flush_save()
                if self.main is not None:
                    try:
                        self.cfg['sash'] = int(self.paned.sashpos(0))
                    except tk.TclError:
                        pass
            if self.root.state() == 'normal':
                self.cfg['geometry'] = self.root.geometry()
            core.save_settings(self.cfg)
            self._clear_clip_now()
            if self.hk is not None:
                self.hk.stop()
            if self.vault is not None:
                self.vault.lock()
                self.vault = None
        finally:
            self.root.destroy()

    def mainloop(self):
        self.root.mainloop()


# --------------------------------------------------------------------------- giris noktalari
def apply_update_main(target, pid):
    root = tk.Tk()
    root.title(TITLE)
    root.configure(bg=PANEL)
    root.geometry('400x110')
    root.resizable(False, False)
    tk.Label(root, text='AGFO Vault %s kuruluyor…' % VERSION, fg=FG, bg=PANEL,
             font=('Segoe UI', 11, 'bold')).pack(pady=(20, 8))
    pb = ttk.Progressbar(root, mode='indeterminate', length=320)
    pb.pack()
    pb.start(12)
    q = queue.Queue()

    def work():
        try:
            if not upd.wait_for_pid(pid, 90):
                raise OSError('Eski sürüm 90 saniyede kapanmadı.')
            upd.replace_target(sys.executable, target)
            upd.launch(target)
            upd.log_line('Update applied: %s' % target)
            q.put(None)
        except Exception as e:
            upd.log_line('Update failed: %r' % e)
            q.put(e)
    threading.Thread(target=work, daemon=True).start()
    out = {}

    def poll():
        try:
            out['err'] = q.get_nowait()
        except queue.Empty:
            root.after(150, poll)
            return
        pb.stop()
        if out['err'] is not None:
            messagebox.showerror('Güncelleme', 'Güncelleme uygulanamadı: %s\n\nYeni sürüm:\n%s' % (out['err'], sys.executable),
                                 parent=root)
        root.destroy()
    root.after(150, poll)
    root.mainloop()
    return 0 if out.get('err') is None else 1


def selftest():
    """Derleme oz-testi: kripto + DPAPI + GUI kurulumu (gecici klasorde)."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix='agfo-vault-selftest-')
    os.environ['AGFO_VAULT_HOME'] = tmp
    try:
        v = core.Vault.create('482913')
        v.add('test', 'API_KEY = abc')
        v.save()
        v.lock()
        v2 = core.Vault.open('482913')
        assert v2.entries[0]['content'] == 'API_KEY = abc'
        if IS_WIN:
            import ctypes
            assert ctypes.sizeof(win.INPUT) == win.expected_input_size(), 'INPUT boyutu'
        app = App()
        app.cfg['auto_update_check'] = False
        app._unlocked(v2)
        app.root.update()
        app.on_close()
        print('AGFO VAULT SELFTEST OK')
        return 0
    except Exception as e:
        print('SELFTEST FAIL: %r' % e)
        return 1
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


_MUTEX = None


def single_instance() -> bool:
    """Ikinci kopya acilirsa mevcut pencereyi one getirir ve False dondurur."""
    global _MUTEX
    if not IS_WIN:
        return True
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        _MUTEX = k32.CreateMutexW(None, False, 'Local\\AGFO-Vault-Instance')
        if k32.GetLastError() == 183:          # ERROR_ALREADY_EXISTS
            u32 = ctypes.windll.user32
            h = u32.FindWindowW(None, TITLE)
            if h:
                u32.ShowWindow(h, 9)            # SW_RESTORE
                u32.SetForegroundWindow(h)
            return False
    except Exception:
        pass
    return True


def _release_mutex():
    global _MUTEX
    if _MUTEX:
        try:
            import ctypes
            ctypes.windll.kernel32.CloseHandle(_MUTEX)
        except Exception:
            pass
    _MUTEX = None


def main():
    argv = sys.argv
    if len(argv) >= 3 and argv[1] == '--apply-update':
        pid = 0
        if '--wait-pid' in argv:
            try:
                pid = int(argv[argv.index('--wait-pid') + 1])
            except (ValueError, IndexError):
                pid = 0
        return apply_update_main(argv[2], pid)
    if len(argv) >= 2 and argv[1] == '--selftest':
        return selftest()
    if IS_WIN:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    if '--as-user' in argv:
        try:
            want = argv[argv.index('--as-user') + 1]
        except IndexError:
            want = ''
        if want and want.casefold() != win.current_user().casefold():
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror(TITLE, 'Yönetici olarak farklı bir Windows hesabıyla açıldı (%s ≠ %s).\n'
                                 'Kasa hesaba bağlı olduğu için açılamaz. Ayarlar\'dan "Yönetici olarak aç" '
                                 'seçeneğini kapatın ya da aynı hesabın yönetici yetkisiyle başlatın.'
                                 % (win.current_user(), want), parent=root)
            return 1
    if not single_instance():
        return 0
    if IS_WIN and '--no-elevate' not in argv and not win.is_elevated():
        try:
            run_admin = bool(core.load_settings().get('run_as_admin', True))
        except Exception:
            run_admin = False
        if run_admin:
            _release_mutex()
            if win.relaunch_elevated(['--as-user', win.current_user()]):
                return 0
            single_instance()                  # UAC reddedildi: yetkisiz devam
    App().mainloop()
    return 0


if __name__ == '__main__':
    sys.exit(main())
