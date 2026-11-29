# -*- coding: utf-8 -*-
"""AGFO Vault - Windows'a ozgu yardimcilar: genel kisayol, SendInput ile yazma, on plan penceresi, yonetici yukseltme.

Windows disinda tum islevler zararsiz sekilde devre disidir (testler Linux'ta da ice aktarabilsin diye).
Yazma SendInput + KEYEVENTF_UNICODE ile yapilir: klavye duzeninden bagimsizdir (Turkce karakterler dahil), pano kullanilmaz.
"""
from __future__ import annotations

import ctypes
import os
import struct
import subprocess
import sys
import threading
import time
from ctypes import wintypes

IS_WIN = sys.platform == 'win32'

MOD_ALT, MOD_CONTROL, MOD_SHIFT, MOD_NOREPEAT = 0x1, 0x2, 0x4, 0x4000
VK_TAB, VK_RETURN, VK_SHIFT, VK_CONTROL, VK_MENU, VK_V = 0x09, 0x0D, 0x10, 0x11, 0x12, 0x56
WM_HOTKEY, WM_QUIT = 0x0312, 0x0012
SW_RESTORE = 9
KEYEVENTF_KEYUP, KEYEVENTF_UNICODE = 0x2, 0x4

ULONG_PTR = ctypes.c_size_t


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [('wVk', wintypes.WORD), ('wScan', wintypes.WORD), ('dwFlags', wintypes.DWORD),
                ('time', wintypes.DWORD), ('dwExtraInfo', ULONG_PTR)]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [('dx', wintypes.LONG), ('dy', wintypes.LONG), ('mouseData', wintypes.DWORD),
                ('dwFlags', wintypes.DWORD), ('time', wintypes.DWORD), ('dwExtraInfo', ULONG_PTR)]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [('uMsg', wintypes.DWORD), ('wParamL', wintypes.WORD), ('wParamH', wintypes.WORD)]


class _INPUTUNION(ctypes.Union):
    _fields_ = [('ki', KEYBDINPUT), ('mi', MOUSEINPUT), ('hi', HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [('type', wintypes.DWORD), ('u', _INPUTUNION)]


def expected_input_size() -> int:
    return 40 if ctypes.sizeof(ctypes.c_void_p) == 8 else 28


_API = {}


def _api():
    """user32/kernel32/shell32 islevlerini tip tanimlariyla bir kez hazirlar."""
    if _API:
        return _API
    u = ctypes.WinDLL('user32', use_last_error=True)
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    s = ctypes.WinDLL('shell32', use_last_error=True)
    H, D, U, I, B = wintypes.HWND, wintypes.DWORD, wintypes.UINT, ctypes.c_int, wintypes.BOOL

    def sig(fn, res, *args):
        fn.restype, fn.argtypes = res, list(args)
        return fn
    _API.update(
        GetForegroundWindow=sig(u.GetForegroundWindow, H),
        SetForegroundWindow=sig(u.SetForegroundWindow, B, H),
        BringWindowToTop=sig(u.BringWindowToTop, B, H),
        IsWindow=sig(u.IsWindow, B, H),
        IsIconic=sig(u.IsIconic, B, H),
        ShowWindow=sig(u.ShowWindow, B, H, I),
        GetWindowTextLengthW=sig(u.GetWindowTextLengthW, I, H),
        GetWindowTextW=sig(u.GetWindowTextW, I, H, wintypes.LPWSTR, I),
        GetWindowThreadProcessId=sig(u.GetWindowThreadProcessId, D, H, ctypes.POINTER(D)),
        AttachThreadInput=sig(u.AttachThreadInput, B, D, D, B),
        GetAsyncKeyState=sig(u.GetAsyncKeyState, ctypes.c_short, I),
        SendInput=sig(u.SendInput, U, U, ctypes.POINTER(INPUT), I),
        RegisterHotKey=sig(u.RegisterHotKey, B, H, I, U, U),
        UnregisterHotKey=sig(u.UnregisterHotKey, B, H, I),
        GetMessageW=sig(u.GetMessageW, I, ctypes.POINTER(wintypes.MSG), H, U, U),
        PostThreadMessageW=sig(u.PostThreadMessageW, B, D, U, wintypes.WPARAM, wintypes.LPARAM),
        ChangeWindowMessageFilterEx=sig(u.ChangeWindowMessageFilterEx, B, H, U, D, ctypes.c_void_p),
        GetCurrentThreadId=sig(k.GetCurrentThreadId, D),
        ShellExecuteW=sig(s.ShellExecuteW, ctypes.c_void_p, H, wintypes.LPCWSTR, wintypes.LPCWSTR,
                          wintypes.LPCWSTR, wintypes.LPCWSTR, I),
        IsUserAnAdmin=sig(s.IsUserAnAdmin, B),
    )
    return _API


# --------------------------------------------------------------------------- yukseltme
def is_elevated() -> bool:
    if not IS_WIN:
        return False
    try:
        return bool(_api()['IsUserAnAdmin']())
    except Exception:
        return False


def current_user() -> str:
    return (os.environ.get('USERNAME') or os.environ.get('USER') or '').strip()


def relaunch_elevated(extra_args) -> bool:
    """Ayni uygulamayi UAC ile yonetici olarak yeniden baslatir. UAC reddedilirse False."""
    if not IS_WIN:
        return False
    if getattr(sys, 'frozen', False):
        exe, args = sys.executable, list(extra_args)
    else:
        pyw = sys.executable
        if pyw.lower().endswith('python.exe'):
            cand = pyw[:-len('python.exe')] + 'pythonw.exe'
            pyw = cand if os.path.exists(cand) else pyw
        exe, args = pyw, [os.path.abspath(sys.argv[0])] + list(extra_args)
    params = subprocess.list2cmdline(args)
    try:
        rc = _api()['ShellExecuteW'](None, 'runas', exe, params, os.path.dirname(os.path.abspath(sys.argv[0])) or None, 1)
        return int(rc or 0) > 32
    except Exception:
        return False


def allow_drop(hwnd: int) -> None:
    """Yetkili pencereye yetkisiz uygulamadan gelen surukle-birak iletilerine izin vermeyi dener (garanti degildir)."""
    if not IS_WIN or not hwnd:
        return
    try:
        for msg in (0x233, 0x49, 0x4A):          # WM_DROPFILES, WM_COPYGLOBALDATA, WM_COPYDATA
            _api()['ChangeWindowMessageFilterEx'](hwnd, msg, 1, None)
    except Exception:
        pass


# --------------------------------------------------------------------------- pencereler
def foreground_window() -> int:
    if not IS_WIN:
        return 0
    return int(_api()['GetForegroundWindow']() or 0)


def window_alive(hwnd: int) -> bool:
    return bool(IS_WIN and hwnd and _api()['IsWindow'](hwnd))


def window_title(hwnd: int) -> str:
    if not IS_WIN or not hwnd:
        return ''
    api = _api()
    n = api['GetWindowTextLengthW'](hwnd)
    if n <= 0:
        return ''
    buf = ctypes.create_unicode_buffer(n + 1)
    api['GetWindowTextW'](hwnd, buf, n + 1)
    return buf.value


def window_pid(hwnd: int) -> int:
    if not IS_WIN or not hwnd:
        return 0
    pid = wintypes.DWORD(0)
    _api()['GetWindowThreadProcessId'](hwnd, ctypes.byref(pid))
    return int(pid.value)


def force_foreground(hwnd: int) -> bool:
    """Pencereyi on plana alir (girdi iplerini gecici baglama yontemiyle)."""
    if not IS_WIN or not hwnd:
        return False
    api = _api()
    try:
        if api['IsIconic'](hwnd):
            api['ShowWindow'](hwnd, SW_RESTORE)
        fg = api['GetForegroundWindow']()
        cur = api['GetCurrentThreadId']()
        fg_tid = api['GetWindowThreadProcessId'](fg, None) if fg else 0
        attached = bool(fg_tid and fg_tid != cur and api['AttachThreadInput'](cur, fg_tid, True))
        try:
            api['BringWindowToTop'](hwnd)
            api['SetForegroundWindow'](hwnd)
        finally:
            if attached:
                api['AttachThreadInput'](cur, fg_tid, False)
        return foreground_window() == hwnd
    except Exception:
        return False


def focus_window(hwnd: int, timeout: float = 2.0) -> bool:
    """Hedef pencereyi on plana getirir ve gercekten on planda oldugunu dogrular."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if not window_alive(hwnd):
            return False
        if foreground_window() == hwnd or force_foreground(hwnd):
            return True
        time.sleep(0.05)
    return foreground_window() == hwnd


def wait_modifiers_released(timeout: float = 2.0) -> bool:
    """Ctrl/Alt/Shift/V birakilana kadar bekler (kisayol tuslari yazimi bozmasin)."""
    if not IS_WIN:
        return True
    api = _api()
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if not any(api['GetAsyncKeyState'](vk) & 0x8000 for vk in (VK_CONTROL, VK_MENU, VK_SHIFT, VK_V)):
            return True
        time.sleep(0.03)
    return False


# --------------------------------------------------------------------------- yazma
def _kbd(vk=0, scan=0, flags=0) -> INPUT:
    i = INPUT()
    i.type = 1
    i.u.ki = KEYBDINPUT(vk, scan, flags, 0, 0)
    return i


def _send(inputs) -> None:
    arr = (INPUT * len(inputs))(*inputs)
    n = _api()['SendInput'](len(inputs), arr, ctypes.sizeof(INPUT))
    if n != len(inputs):
        raise OSError('SendInput %d/%d basarili (hata %d). Hedef pencere yonetici olarak calisiyorsa Vault de '
                      'yonetici olmali.' % (n, len(inputs), ctypes.get_last_error()))


def press_vk(vk: int) -> None:
    _send([_kbd(vk=vk), _kbd(vk=vk, flags=KEYEVENTF_KEYUP)])


def unicode_units(ch: str):
    raw = ch.encode('utf-16-le')
    return struct.unpack('<%dH' % (len(raw) // 2), raw)


def type_text(text: str, delay: float = 0.004, guard=None) -> None:
    for i, ch in enumerate(text):
        if ch == '\r':
            continue
        if guard is not None and i % 8 == 7 and not guard():
            raise OSError('Hedef pencere on planda degil, yazma durduruldu.')
        if ch == '\n':
            press_vk(VK_RETURN)
        elif ch == '\t':
            press_vk(VK_TAB)
        else:
            seq = []
            for code in unicode_units(ch):
                seq.append(_kbd(scan=code, flags=KEYEVENTF_UNICODE))
                seq.append(_kbd(scan=code, flags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
            _send(seq)
        time.sleep(delay)


def run_sequence(seq, guard=None) -> None:
    """core.autotype_sequence ciktisini uygular: ('text', s) | ('key', 'tab'|'enter').
    guard() her adimdan once cagrilir; False donerse yazma durdurulur (yanlis pencereye yazmamak icin)."""
    for kind, val in seq:
        if guard is not None and not guard():
            raise OSError('Hedef pencere on planda degil, yazma durduruldu.')
        if kind == 'text':
            type_text(val, guard=guard)
        elif val == 'tab':
            press_vk(VK_TAB)
        elif val == 'enter':
            press_vk(VK_RETURN)
        time.sleep(0.06)


# --------------------------------------------------------------------------- genel kisayol
class HotkeyListener:
    """Ayri bir iste RegisterHotKey + ileti dongusu. callback kisayol iste cagrilir (kisa tutun)."""

    def __init__(self, vk: int, mods: int, callback):
        self.vk, self.mods, self.callback = vk, mods, callback
        self.ok = False
        self.error = 0
        self._tid = 0
        self._ready = threading.Event()
        self._thread = None

    def start(self) -> bool:
        if not IS_WIN:
            return False
        self._thread = threading.Thread(target=self._run, name='agfo-vault-hotkey', daemon=True)
        self._thread.start()
        self._ready.wait(3.0)
        return self.ok

    def _run(self):
        api = _api()
        self._tid = api['GetCurrentThreadId']()
        self.ok = bool(api['RegisterHotKey'](None, 1, self.mods | MOD_NOREPEAT, self.vk))
        if not self.ok:
            self.error = ctypes.get_last_error()
        self._ready.set()
        if not self.ok:
            return
        msg = wintypes.MSG()
        try:
            while api['GetMessageW'](ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == WM_HOTKEY:
                    try:
                        self.callback()
                    except Exception:
                        pass
        finally:
            api['UnregisterHotKey'](None, 1)

    def stop(self) -> None:
        if IS_WIN and self._tid and self.ok:
            try:
                _api()['PostThreadMessageW'](self._tid, WM_QUIT, 0, 0)
            except Exception:
                pass
        self.ok = False
