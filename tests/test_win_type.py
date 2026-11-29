"""Windows: SendInput ile gercek yazma testi (Tk Entry'ye; Turkce karakter + Tab). Odak alinamazsa SKIP."""
import pathlib
import sys

if sys.platform != 'win32':
    print('SKIP: Windows degil')
    sys.exit(0)
sys.path.insert(0, str(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else '.').resolve()))
import tkinter as tk  # noqa: E402

import vault_win as w  # noqa: E402

root = tk.Tk()
a, b = tk.Entry(root), tk.Entry(root)
a.pack()
b.pack()
root.geometry('300x80+50+50')
root.update()
hwnd = int(root.wm_frame(), 16)
root.attributes('-topmost', True)
root.update()
if not w.focus_window(hwnd, 3.0):
    print('SKIP: on plan alinamadi (CI oturumu)')
    sys.exit(0)
a.focus_force()
root.update()
seq = [('text', 'ayşe-ğüöçİ'), ('key', 'tab'), ('text', 'pa ss😀')]
import threading  # noqa: E402
t = threading.Thread(target=lambda: w.run_sequence(seq, guard=lambda: w.foreground_window() == hwnd))
t.start()
while t.is_alive():
    root.update()
root.update()
got = (a.get(), b.get())
print('typed:', ascii(got))
if got != ('ayşe-ğüöçİ', 'pa ss😀'):
    print('FAIL: beklenen yazim olmadi')
    sys.exit(1)
print('WIN TYPE OK')
