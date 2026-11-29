"""AGFO Vault - vault_core birim testleri (Windows gerektirmez; DPAPI Windows disinda devre disidir).

    python -I tests/test_core.py <vault klasoru>
"""
import json
import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1])
sys.path.insert(0, str(ROOT))
os.environ['AGFO_VAULT_HOME'] = tempfile.mkdtemp(prefix='agfo-vault-test-')
import vault_core as c  # noqa: E402

PASSED = []
PIN = '582047'


def test(fn):
    fn()
    PASSED.append(fn.__name__)
    return fn


def fresh(name):
    p = c.data_dir() / name
    for suffix in ('', '.bak', '.tmp'):
        q = pathlib.Path(str(p) + suffix) if suffix != '.bak' else p.with_suffix('.bak')
        if q.exists():
            q.unlink()
    return p


@test
def pin_rules():
    assert c.pin_problem('12') is not None
    assert c.pin_problem('123456') is not None          # ardisik
    assert c.pin_problem('111111') is not None          # tekrar
    assert c.pin_problem('12a456') is not None
    assert c.pin_problem('١٢٣٤٥٦') is not None          # ASCII olmayan rakam
    assert c.pin_problem('1' * 13) is not None
    assert c.pin_problem(PIN) is None


@test
def create_open_roundtrip():
    p = fresh('v1.dat')
    v = c.Vault.create(PIN, path=p)
    e = v.add('openai', 'OPENAI_API_KEY=sk-test-123\nORG = agfo', 'API')
    v.save()
    raw = p.read_text(encoding='utf-8')
    assert 'sk-test-123' not in raw and 'openai' not in raw       # ad da sifreli
    v.lock()
    v2 = c.Vault.open(PIN, path=p)
    assert v2.get(e['id'])['content'].startswith('OPENAI_API_KEY=sk-test-123')
    assert v2.get(e['id'])['category'] == 'API'


@test
def wrong_pin_rejected():
    p = fresh('v2.dat')
    c.Vault.create(PIN, path=p)
    try:
        c.Vault.open('582048', path=p)
    except c.BadPin:
        pass
    else:
        raise AssertionError('hatali PIN kabul edildi')


@test
def tamper_detected():
    p = fresh('v3.dat')
    v = c.Vault.create(PIN, path=p)
    v.add('x', 'y')
    v.save()
    doc = json.loads(p.read_text(encoding='utf-8'))
    doc['kdf']['n'] = 2 ** 15                    # basliga dokunmak AAD'yi bozar
    p.write_text(json.dumps(doc), encoding='utf-8')
    try:
        c.Vault.open(PIN, path=p)
    except c.BadPin:
        pass
    else:
        raise AssertionError('degistirilmis baslik fark edilmedi')


@test
def backup_file_kept():
    p = fresh('v4.dat')
    v = c.Vault.create(PIN, path=p)
    v.add('a', '1')
    v.save()
    assert p.with_suffix('.bak').exists()
    c.Vault.open(PIN, path=p.with_suffix('.bak'))   # onceki surum da acilabilir


@test
def change_pin_works():
    p = fresh('v5.dat')
    v = c.Vault.create(PIN, path=p)
    v.add('a', 'gizli')
    v.save()
    assert v.verify_pin(PIN) and not v.verify_pin('999111')
    v.change_pin('730519')
    v.lock()
    try:
        c.Vault.open(PIN, path=p)
        raise AssertionError('eski PIN hala calisiyor')
    except c.BadPin:
        pass
    assert c.Vault.open('730519', path=p).entries[0]['content'] == 'gizli'


@test
def names_unique_and_update():
    p = fresh('v6.dat')
    v = c.Vault.create(PIN, path=p)
    a = v.add('db', '1', 'Sunucu')
    b = v.add('db', '2', 'Sunucu')
    assert b['name'] == 'db (2)'
    c2 = v.add('db', '3', 'Diger')
    assert c2['name'] == 'db'
    v.update(c2['id'], category='Sunucu')
    assert v.get(c2['id'])['name'] == 'db (3)'
    v.update(a['id'], name='  ')
    assert v.get(a['id'])['name'] == 'Adsız'
    assert v.categories() == ['Sunucu']
    assert v.rename_category('Sunucu', 'Hetzner') == 3
    assert len(v.search('hetzner')) == 3 and len(v.search('3')) == 1
    assert v.delete(a['id']) and not v.delete(a['id'])


@test
def portable_backup():
    p = fresh('v7.dat')
    v = c.Vault.create(PIN, path=p)
    e = v.add('mail', 'SMTP_PASS = q1w2', 'Mail')
    bk = c.data_dir() / 'yedek.agfovault'
    try:
        v.export_backup(bk, 'kisa')
        raise AssertionError('kisa parola kabul edildi')
    except c.VaultError:
        pass
    v.export_backup(bk, 'uzun-yedek-parolasi')
    assert 'q1w2' not in bk.read_text(encoding='utf-8')
    try:
        c.read_backup(bk, 'yanlis-parola-123')
        raise AssertionError('yanlis yedek parolasi kabul edildi')
    except c.BadPin:
        pass
    entries = c.read_backup(bk, 'uzun-yedek-parolasi')
    p2 = fresh('v7b.dat')
    w = c.Vault.create('604217', path=p2)
    assert w.merge_entries(entries) == (1, 0)
    assert w.merge_entries(entries) == (0, 0)            # ayni yedek tekrar: degisiklik yok
    assert w.get(e['id'])['content'] == 'SMTP_PASS = q1w2'


@test
def lockout_backoff():
    c.reset_fails()
    assert c.lockout_delay(2) == 0 and c.lockout_delay(3) == 5 and c.lockout_delay(30) == 300
    c.register_fail(now=1000)
    c.register_fail(now=1000)
    assert c.lockout_remaining(now=1000) == 0
    c.register_fail(now=1000)
    assert c.lockout_remaining(now=1001) == 4
    c.reset_fails()
    assert c.lockout_remaining() == 0 and c.failed_attempts() == 0


@test
def import_helpers():
    d = pathlib.Path(tempfile.mkdtemp())
    (d / 'keys').mkdir()
    (d / 'keys' / 'openai.txt').write_text('KEY=1', encoding='utf-8')
    (d / 'keys' / '.env').write_bytes('DB_PASS=şifre'.encode('cp1254'))
    (d / 'keys' / 'bin.dat').write_bytes(b'\x00\x01\x02')
    (d / 'tek.json').write_text('{"a": 1}', encoding='utf-8-sig')
    (d / 'u16.txt').write_bytes('ÇĞ=1'.encode('utf-16'))
    got = c.collect_files([str(d / 'keys'), str(d / 'tek.json'), str(d / 'tek.json')])
    names = sorted(p.name for p, _ in got)
    assert names == ['.env', 'bin.dat', 'openai.txt', 'tek.json'], names
    assert dict((p.name, cat) for p, cat in got)['openai.txt'] == 'keys'
    assert c.read_text_file(d / 'keys' / '.env')[0] == 'DB_PASS=şifre'
    assert c.read_text_file(d / 'keys' / 'bin.dat')[0] is None
    assert c.read_text_file(d / 'tek.json')[0] == '{"a": 1}'
    assert c.read_text_file(d / 'u16.txt')[0] == 'ÇĞ=1'
    assert c.entry_name_for(d / 'keys' / 'openai.txt') == 'openai'
    assert c.entry_name_for(d / 'keys' / '.env') == '.env'
    assert c.entry_name_for(d / 'tek.json') == 'tek.json'
    f = d / 'sil.txt'
    f.write_text('x' * 5000, encoding='utf-8')
    assert c.secure_delete(f) and not f.exists()


@test
def masking_and_values():
    txt = '# OpenAI\nOPENAI_API_KEY = sk-abc\nhost: db.example\nhttps://user:pw@site\n\nsadecesifre'
    m = c.mask_text(txt).split('\n')
    assert m[0] == '# OpenAI'
    assert m[1].startswith('OPENAI_API_KEY = ') and 'sk-abc' not in m[1]
    assert m[2].startswith('host: ') and 'db.example' not in m[2]
    assert 'pw' not in m[3] and m[4] == '' and 'sadece' not in m[5]
    assert c.mask_text('# password: x').count('x') == 0
    assert c.line_value('OPENAI_API_KEY = "sk-abc"') == 'sk-abc'
    assert c.line_value('export TOKEN=xyz') == 'xyz'
    assert c.line_value('  https://a.b/c?d=1 ') == 'https://a.b/c?d=1'
    assert c.line_value('duzsifre') == 'duzsifre'


@test
def password_csv():
    # Edge/Chrome bicimi
    csv = 'name,url,username,password,note\nGitHub,https://github.com/login,testuser,p@ss w1,2fa açık\n'\
          ',http://10.0.0.1,,only-pass,\nBos,,,,\n'
    rows = c.parse_password_csv(csv)
    assert len(rows) == 2, rows
    assert rows[0] == {'name': 'GitHub', 'url': 'https://github.com/login', 'username': 'testuser',
                       'password': 'p@ss w1', 'note': '2fa açık'}
    assert rows[1]['name'] == '10.0.0.1' and rows[1]['password'] == 'only-pass'
    # ad yoksa host'tan turetilir
    rows2 = c.parse_password_csv('url,username,password\nhttps://www.hetzner.com/x,root,secret\n')
    assert rows2[0]['name'] == 'hetzner.com'
    # noktali virgul ayrac + farkli sutun adlari
    rows3 = c.parse_password_csv('website;login;pwd\nsite.tr;admin;1234\n')
    assert rows3[0]['username'] == 'admin' and rows3[0]['password'] == '1234'
    # parola/kullanici sutunu yoksa bos
    assert c.parse_password_csv('a,b\n1,2\n') == []
    assert c.parse_password_csv('') == []
    # icerik bicimi maskeleme ve degerle uyumlu
    txt = c.credential_text(rows[0])
    assert 'password = p@ss w1' in txt and 'username: testuser' in txt
    assert 'p@ss w1' not in c.mask_text(txt)
    assert c.line_value('password = p@ss w1') == 'p@ss w1'


@test
def runnable_detection():
    assert c.runnable_ext({'name': 'deploy.ps1', 'source': '', 'content': 'Write-Host hi'}) == '.ps1'
    assert c.runnable_ext({'name': 'backup.bat', 'content': 'echo x'}) == '.bat'
    assert c.runnable_ext({'name': 'tool.cmd', 'content': ''}) == '.cmd'
    # kaynak yolundan
    assert c.runnable_ext({'name': 'script', 'source': r'C:\x\run.py', 'content': 'print(1)'}) == '.py'
    # shebang
    assert c.runnable_ext({'name': 'noext', 'source': '', 'content': '#!/usr/bin/env python3\nprint(1)'}) == '.py'
    # calistirilamaz
    assert c.runnable_ext({'name': 'openai', 'source': 'openai.txt', 'content': 'KEY=1'}) is None
    assert c.runnable_ext({'name': 'notlar', 'content': 'sadece metin'}) is None


@test
def run_script_and_argv():
    e = {'name': 'de ploy.ps1', 'content': "Write-Host 'hi'\n$x = 1", 'source': ''}
    path = c.write_run_script(e, '.ps1')
    try:
        assert path.suffix == '.ps1' and path.parent == c.run_dir()
        assert path.name.startswith('de_ploy-')             # ad temizlenir, uzantidan tekillesir
        assert path.read_text(encoding='utf-8').startswith("Write-Host 'hi'")
        argv = c.run_argv('.ps1', path)
        assert argv[0].lower().endswith('powershell.exe') and '-ExecutionPolicy' in argv and str(path) in argv
        assert c.run_argv('.bat', path)[1] == '/c'
        assert c.run_scrub_env().get('PYINSTALLER_RESET_ENVIRONMENT') == '1'
    finally:
        c.secure_delete(path)
    assert not path.exists()


@test
def settings_roundtrip():
    cfg = c.load_settings()
    assert cfg['auto_lock_min'] == 5
    cfg['auto_lock_min'] = 12
    cfg['bilinmeyen'] = 1
    c.save_settings(cfg)
    again = c.load_settings()
    assert again['auto_lock_min'] == 12 and 'bilinmeyen' not in again


@test
def autotype_helpers():
    txt = "# not\nurl: https://mail.example.com/x\nKullanıcı Adı: ali@x.com\nŞifre = 'pa ss'\n"
    cr = c.parse_credentials(txt)
    assert cr == {'username': 'ali@x.com', 'password': 'pa ss', 'url': 'https://mail.example.com/x'}, cr
    assert c.parse_credentials('tek-123')['password'] == 'tek-123'
    assert c.parse_credentials('FOO = abc')['password'] == ''   # bilinmeyen anahtar sifre sayilmaz
    assert c.parse_credentials('token: xyz')['password'] == 'xyz'
    assert c.autotype_sequence(cr) == [('text', 'ali@x.com'), ('key', 'tab'), ('text', 'pa ss'), ('key', 'enter')]
    assert c.autotype_sequence(cr, False)[-1] == ('text', 'pa ss')
    assert c.autotype_sequence({'password': 'p'}) == [('text', 'p'), ('key', 'enter')]
    assert c.autotype_sequence({}) == []
    ents = [{'name': 'Zeta', 'content': 'password=1'}, {'name': 'Example Mail', 'content': txt}]
    assert c.autotype_rank('Sign in - Example Mail', ents)[0]['name'] == 'Example Mail'
    assert c.autotype_rank('Hesabim', ents)[0]['name'] == 'Example Mail'   # esitlikte ada gore: E < Z
    assert c.load_settings()['run_as_admin'] is True and c.VERSION == '1.1.0'


@test
def win_helpers_import():
    import vault_win as w
    assert w.unicode_units('a') == (97,) and w.unicode_units('😀') == (0xD83D, 0xDE00)
    assert w.expected_input_size() in (28, 40)
    assert w.is_elevated() is False or w.IS_WIN


print('OK %d test: %s' % (len(PASSED), ', '.join(PASSED)))
