"""AGFO Vault - GUI akis testi (X/Windows ekrani gerekir; Linux CI'da xvfb-run ile).

    python -I tests/test_gui.py <vault klasoru> [ekran-goruntusu.png]
"""
import os
import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1])
SHOT = sys.argv[2] if len(sys.argv) > 2 else None
sys.path.insert(0, str(ROOT))
os.environ['AGFO_VAULT_HOME'] = tempfile.mkdtemp(prefix='agfo-vault-gui-')

import importlib.machinery  # noqa: E402
import importlib.util  # noqa: E402
from tkinter import messagebox  # noqa: E402

_loader = importlib.machinery.SourceFileLoader('vault_app', str(ROOT / 'app.pyw'))
spec = importlib.util.spec_from_loader('vault_app', _loader)
appmod = importlib.util.module_from_spec(spec)
_loader.exec_module(appmod)
core = appmod.core

ASKED = []
messagebox.askyesno = lambda *a, **k: (ASKED.append(a[1] if len(a) > 1 else ''), True)[1]
messagebox.showinfo = messagebox.showwarning = messagebox.showerror = lambda *a, **k: ASKED.append(a[1] if len(a) > 1 else '')


def pump(app, secs=0.3):
    end = time.time() + secs
    while time.time() < end:
        app.root.update()
        time.sleep(0.02)


def wait(app, cond, secs=20):
    end = time.time() + secs
    while time.time() < end:
        app.root.update()
        if cond():
            return True
        time.sleep(0.03)
    raise AssertionError('zaman asimi')


app = appmod.App()
app.cfg['auto_update_check'] = False
pump(app)
assert app.setup_mode, 'ilk acilista kurulum ekrani beklenirdi'

# 1) kasa olustur
app.pin1.set('604218')
app.pin2.set('604219')
app.unlock()
assert 'aynı değil' in app.lock_msg.cget('text')
app.pin2.set('604218')
app.unlock()
wait(app, lambda: app.vault is not None)

# 2) surukle-birak ile ayni yol: klasor + dosyalar
src = pathlib.Path(tempfile.mkdtemp())
(src / 'Hetzner').mkdir()
(src / 'Hetzner' / 'root.txt').write_text('host = 10.0.0.1\nuser: root\npassword = S3cr3t!', encoding='utf-8')
(src / 'Hetzner' / '.env').write_text('DB_PASS="xyz"\nAPI_TOKEN=tok_123', encoding='utf-8')
(src / 'openai.txt').write_text('OPENAI_API_KEY = sk-proj-abc\n# not', encoding='utf-8')
(src / 'resim.png').write_bytes(b'\x89PNG\x00\x00')
app.import_paths([str(src / 'Hetzner'), str(src / 'openai.txt'), str(src / 'resim.png')])
pump(app)
assert len(app.vault.entries) == 3, app.vault.entries
assert not (src / 'openai.txt').exists(), 'orijinal silinmeliydi (onay verildi)'
assert sorted(app.vault.categories()) == ['Genel', 'Hetzner']
assert app.tree.exists('cat::Hetzner') and app.tree.exists('cat::Genel')

# 3) secim, duzenleme, otomatik kayit
oid = [e['id'] for e in app.vault.entries if e['name'] == 'openai'][0]
app.select(oid)
pump(app)
assert app.current_id == oid and 'sk-proj-abc' in app.text.get('1.0', 'end')
app.text.insert('end', '\nORG = agfo')
pump(app, 1.4)
assert 'ORG = agfo' in app.vault.get(oid)['content'] and not app.dirty

# 4) gizle / goster
app.toggle_hidden()
pump(app)
shown = app.text.get('1.0', 'end')
assert 'sk-proj-abc' not in shown and 'OPENAI_API_KEY' in shown
assert app.hide_btn.cget('text') == 'Göster'
app.copy_secret(core.line_value(app._real_line('1.0')), 'Değer')
assert app.root.clipboard_get() == 'sk-proj-abc'
app._clear_clip_now()
app.toggle_hidden()
pump(app)

# 5) arama
app.search.focus_set()
pump(app)
app.q_var.set('tok_')
pump(app)
assert app.tree.get_children('') == ('cat::Hetzner',)
app.q_var.set('')
pump(app)

# 6) yedek + kilitle + hatali/dogru PIN
if SHOT:
    app.select(oid)
    pump(app, 0.5)
    os.system('import -window root %s 2>/dev/null' % SHOT)
bk = pathlib.Path(os.environ['AGFO_VAULT_HOME']) / 'y.agfovault'
app.vault.export_backup(bk, 'yedek-parolasi-1')
app.lock()
pump(app)
assert app.vault is None and not app.setup_mode
app.pin1.set('111222')
app.unlock()
wait(app, lambda: not app.busy)
assert 'Hatalı' in app.lock_msg.cget('text')
core.reset_fails()
app.pin1.set('604218')
app.unlock()
wait(app, lambda: app.vault is not None)
assert len(app.vault.entries) == 3

# 6b) tarayici CSV ice aktarma (surukle-birak yolu + otomatik taninma)
csvp = src / 'edge-passwords.csv'
csvp.write_text('name,url,username,password\nGmail,https://mail.google.com,testuser2,göz-ardı\n'
                ',https://github.com,testuser,tok123\n', encoding='utf-8')
before = len(app.vault.entries)
app.import_paths([str(csvp)])
pump(app)
assert len(app.vault.entries) == before + 2, 'CSV 2 kayit olmaliydi'
assert not csvp.exists(), 'CSV silinmeliydi (onay verildi)'
gm = [e for e in app.vault.entries if e['name'] == 'Gmail'][0]
assert 'password = göz-ardı' in gm['content'] and gm['category'] == 'Edge'
app.toggle_hidden(); app.select(gm['id']); pump(app)
assert 'göz-ardı' not in app.text.get('1.0', 'end')      # maskeleniyor
app.toggle_hidden(); pump(app)

# 6c) betik tanima + calistirma (sahte Popen ile)
launched = {}


class FakeProc:
    def __init__(self, argv):
        launched['argv'] = argv

    def wait(self):
        return 0
appmod.subprocess.Popen = lambda argv, **k: FakeProc(argv)
ps = app.vault.add('deploy.ps1', "Write-Host 'merhaba'", 'Betikler')
app.refresh_tree(select=ps['id'])
app.select(ps['id'])
pump(app)
assert 'PowerShell' in app.run_btn.cget('text') and 'disabled' not in app.run_btn.state()
import vault_core as _vc  # noqa: E402
_real_win = _vc.IS_WIN
_vc.IS_WIN = True
try:
    app.run_selected()
    pump(app, 0.4)
finally:
    _vc.IS_WIN = _real_win
assert launched.get('argv') and launched['argv'][0].lower().endswith('powershell.exe')
assert any(str(a).endswith('.ps1') for a in launched['argv'])
# calistirilamaz kayitta dugme pasif
app.select(oid)
pump(app)
assert 'disabled' in app.run_btn.state()
app.select(ps['id']); pump(app); app.delete_selected(); pump(app)   # betik kaydini kaldir (sayim net kalsin)

# 7) silme
n_before = len(app.vault.entries)
app.select(oid)
pump(app)
app.delete_selected()
pump(app)
assert app.vault.get(oid) is None and len(app.vault.entries) == n_before - 1
app._merge_backup(core.read_backup(bk, 'yedek-parolasi-1'))
assert app.vault.get(oid) is not None



# 8) otomatik doldurma: secici + dizi (yazma taklit edilir)
typed = {}
app._type_into = lambda hwnd, seq: typed.update(hwnd=hwnd, seq=seq)
login = app.vault.add('Örnek Site', 'url: https://ornek.example\nkullanıcı: ayşe\nşifre = gizli-ğüş', 'Web')
app.open_picker(0)
pump(app)
assert app.picker is not None
app.pick_entry(login, 0)
wait(app, lambda: 'seq' in typed, 5)
assert app.picker is None
assert typed['seq'] == [('text', 'ayşe'), ('key', 'tab'), ('text', 'gizli-ğüş'), ('key', 'enter')], typed
app.open_picker(0)
pump(app)
app.lock()
pump(app)
assert app.picker is None, 'kilitlenince secici kapanmali'

app.on_close()
print('AGFO VAULT GUI OK')
