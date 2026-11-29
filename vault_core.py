# -*- coding: utf-8 -*-
"""AGFO Vault 1.0.0 - GUI'den bagimsiz cekirdek: sifreleme, kasa dosyasi, PIN kilidi, ice aktarma.

Sifreleme:
- Anahtar = scrypt(PIN, tuz + baglama_sirri)  (N=2^17, r=8, p=1 -> ~128 MB, yaklasik 0.5 sn).
- Baglama sirri 32 rastgele bayttir ve Windows DPAPI ile (CryptProtectData, bu Windows kullanicisina
  bagli) sarilarak dosyada tutulur. Dosya baska bir bilgisayara/kullaniciya kopyalanirsa sir acilamaz;
  PIN kisa olsa da kaba kuvvetle denenemez.
- Icerik AES-256-GCM ile sifrelenir; basliktaki alanlar dogrulanmis ek veri (AAD) olarak baglanir.
- Tasinabilir yedek (.agfovault): ayri bir yedek parolasiyla, DPAPI'siz; baska bilgisayara aktarmak icindir.

Kullanici verisi: %APPDATA%\\AGFO\\Vault (vault.dat, vault.bak, settings.json, state.json).
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import pathlib
import re
import sys
import time
import uuid

VERSION = '1.1.0'
APP_NAME = 'AGFO Vault'
IS_WIN = sys.platform == 'win32'

FORMAT = 'agfo-vault'
BACKUP_FORMAT = 'agfo-vault-backup'
FILE_VERSION = 1
KDF_N, KDF_R, KDF_P = 2 ** 17, 8, 1
KDF_MAXMEM = 512 * 1024 * 1024
PIN_MIN, PIN_MAX = 6, 12
BACKUP_PASS_MIN = 10
MAX_IMPORT_BYTES = 2 * 1024 * 1024
MAX_IMPORT_FILES = 500
DEFAULT_CATEGORY = 'Genel'
DPAPI_ENTROPY = b'AGFO-Vault/1'

DEFAULT_SETTINGS = {
    'auto_lock_min': 5,          # 0 = kapali
    'lock_on_minimize': False,
    'hide_content': False,       # icerik maskeli acilsin
    'clipboard_clear_s': 30,     # 0 = temizleme
    'auto_update_check': True,
    'run_as_admin': True,        # yonetici olarak ac (yetkili pencerelere yazabilmek icin)
    'autotype': True,            # Ctrl+Alt+V ile otomatik doldurma
    'autotype_enter': True,      # sifreden sonra Enter
    'geometry': '',
    'sash': 300,
}


class VaultError(Exception):
    pass


class BadPin(VaultError):
    pass


class BindingError(VaultError):
    pass


# --------------------------------------------------------------------------- yollar
def data_dir() -> pathlib.Path:
    override = os.environ.get('AGFO_VAULT_HOME')
    if override:
        p = pathlib.Path(override)
    else:
        base = os.environ.get('APPDATA') or str(pathlib.Path.home())
        p = pathlib.Path(base) / 'AGFO' / 'Vault'
    p.mkdir(parents=True, exist_ok=True)
    return p


def vault_path() -> pathlib.Path:
    return data_dir() / 'vault.dat'


def now_iso() -> str:
    return datetime.datetime.now().replace(microsecond=0).isoformat()


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode('ascii')


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode('ascii'), validate=True)


# --------------------------------------------------------------------------- ayarlar / durum
def _read_json(path: pathlib.Path, default):
    try:
        with open(path, 'r', encoding='utf-8') as f:
            val = json.load(f)
        return val if isinstance(val, type(default)) else default
    except (OSError, ValueError):
        return default


def _write_json(path: pathlib.Path, obj) -> None:
    tmp = path.with_name(path.name + '.tmp')
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def load_settings() -> dict:
    cfg = dict(DEFAULT_SETTINGS)
    cfg.update({k: v for k, v in _read_json(data_dir() / 'settings.json', {}).items() if k in DEFAULT_SETTINGS})
    return cfg


def save_settings(cfg: dict) -> None:
    try:
        _write_json(data_dir() / 'settings.json', {k: cfg.get(k, v) for k, v in DEFAULT_SETTINGS.items()})
    except OSError:
        pass


# Hatali PIN gecikmesi. Asil koruma DPAPI + scrypt'tir; bu, ekran basinda tahmin denemelerini yavaslatir.
def _state_path() -> pathlib.Path:
    return data_dir() / 'state.json'


def lockout_delay(fails: int) -> int:
    if fails < 3:
        return 0
    return int(min(300, 5 * 2 ** (fails - 3)))


def lockout_remaining(now=None) -> int:
    st = _read_json(_state_path(), {})
    until = float(st.get('until', 0) or 0)
    left = until - (time.time() if now is None else now)
    return int(left + 0.999) if left > 0 else 0


def failed_attempts() -> int:
    return int(_read_json(_state_path(), {}).get('fails', 0) or 0)


def register_fail(now=None) -> int:
    st = _read_json(_state_path(), {})
    fails = int(st.get('fails', 0) or 0) + 1
    delay = lockout_delay(fails)
    try:
        _write_json(_state_path(), {'fails': fails, 'until': (time.time() if now is None else now) + delay})
    except OSError:
        pass
    return fails


def reset_fails() -> None:
    try:
        _write_json(_state_path(), {'fails': 0, 'until': 0})
    except OSError:
        pass


# --------------------------------------------------------------------------- PIN
def pin_problem(pin: str):
    """Gecerliyse None, degilse kisa hata metni."""
    if not pin or not pin.isdigit() or not pin.isascii():
        return 'PIN yalnızca rakamlardan oluşmalı.'
    if len(pin) < PIN_MIN:
        return 'PIN en az %d haneli olmalı.' % PIN_MIN
    if len(pin) > PIN_MAX:
        return 'PIN en fazla %d haneli olabilir.' % PIN_MAX
    if len(set(pin)) == 1 or pin in '01234567890123' or pin in '98765432109876':
        return 'Bu PIN tahmin edilmesi çok kolay.'
    return None


# --------------------------------------------------------------------------- DPAPI
def dpapi_available() -> bool:
    return IS_WIN


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]

    def mk(b: bytes):
        buf = ctypes.create_string_buffer(b, len(b))
        return BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32 = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(BLOB), ctypes.c_void_p, ctypes.POINTER(BLOB), ctypes.c_void_p,
                   ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(BLOB)]
    fn.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    src, _k1 = mk(data)
    ent, _k2 = mk(DPAPI_ENTROPY)
    out = BLOB()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    if not fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise BindingError('Windows DPAPI hatası (%d).' % ctypes.get_last_error())
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def dpapi_protect(data: bytes) -> bytes:
    return _dpapi(data, True)


def dpapi_unprotect(data: bytes) -> bytes:
    return _dpapi(data, False)


# --------------------------------------------------------------------------- kripto
def derive_key(secret_text: str, salt: bytes, extra: bytes = b'', n=KDF_N, r=KDF_R, p=KDF_P) -> bytearray:
    k = hashlib.scrypt(secret_text.encode('utf-8'), salt=salt + extra, n=int(n), r=int(r), p=int(p),
                       maxmem=KDF_MAXMEM, dklen=32)
    return bytearray(k)


def _aad(header: dict) -> bytes:
    keys = ('format', 'version', 'kdf', 'binding', 'secret')
    return json.dumps({k: header.get(k) for k in keys}, sort_keys=True, separators=(',', ':')).encode('utf-8')


def _encrypt(key, header: dict, payload: dict) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    raw = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    ct = AESGCM(bytes(key)).encrypt(nonce, raw, _aad(header))
    out = dict(header)
    out['nonce'] = _b64e(nonce)
    out['ct'] = _b64e(ct)
    return out


def _decrypt(key, doc: dict) -> dict:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        raw = AESGCM(bytes(key)).decrypt(_b64d(doc['nonce']), _b64d(doc['ct']), _aad(doc))
    except InvalidTag:
        raise BadPin('Hatalı PIN.')
    payload = json.loads(raw.decode('utf-8'))
    if not isinstance(payload, dict):
        raise VaultError('Kasa içeriği bozuk.')
    return payload


def _wipe(b) -> None:
    if isinstance(b, bytearray):
        for i in range(len(b)):
            b[i] = 0


def _atomic_write_bytes(path: pathlib.Path, data: bytes, keep_backup: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.tmp')
    with open(tmp, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    if keep_backup and path.exists():
        bak = path.with_suffix('.bak')
        try:
            with open(path, 'rb') as src, open(bak, 'wb') as dst:
                dst.write(src.read())
        except OSError:
            pass
    os.replace(tmp, path)


def _read_doc(path: pathlib.Path, fmt: str) -> dict:
    try:
        with open(path, 'r', encoding='utf-8') as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise VaultError('Dosya okunamadı: %s' % e)
    if not isinstance(doc, dict) or doc.get('format') != fmt:
        raise VaultError('Bu dosya bir AGFO Vault dosyası değil.')
    if int(doc.get('version', 0)) > FILE_VERSION:
        raise VaultError('Dosya daha yeni bir AGFO Vault sürümüyle oluşturulmuş.')
    return doc


def _kdf_params(doc: dict):
    kdf = doc.get('kdf') or {}
    if kdf.get('name') != 'scrypt':
        raise VaultError('Desteklenmeyen anahtar türetme yöntemi.')
    n, r, p = int(kdf['n']), int(kdf['r']), int(kdf['p'])
    if n < 2 ** 14 or n > 2 ** 20 or r < 1 or r > 32 or p < 1 or p > 4:
        raise VaultError('Geçersiz anahtar türetme parametreleri.')
    return _b64d(kdf['salt']), n, r, p


def _new_header(bind: bool):
    """(baslik, baglama_sirri) dondurur."""
    salt = os.urandom(16)
    secret = b''
    blob = ''
    binding = 'none'
    if bind and dpapi_available():
        secret = os.urandom(32)
        blob = _b64e(dpapi_protect(secret))
        binding = 'dpapi'
    header = {'format': FORMAT, 'version': FILE_VERSION,
              'kdf': {'name': 'scrypt', 'n': KDF_N, 'r': KDF_R, 'p': KDF_P, 'salt': _b64e(salt)},
              'binding': binding, 'secret': blob}
    return header, salt, secret


def _unwrap_secret(doc: dict) -> bytes:
    if doc.get('binding') == 'dpapi':
        if not dpapi_available():
            raise BindingError('Bu kasa bir Windows kullanıcısına bağlı; burada açılamaz.')
        try:
            return dpapi_unprotect(_b64d(doc.get('secret') or ''))
        except BindingError:
            raise BindingError('Kasa başka bir Windows kullanıcısına veya bilgisayara bağlı. '
                               'Taşınabilir yedekten geri yükleyin.')
    return b''


# --------------------------------------------------------------------------- kasa
def _clean_name(name: str) -> str:
    name = re.sub(r'[\r\n\t]+', ' ', str(name or '')).strip()
    return name[:120] or 'Adsız'


def _clean_cat(cat: str) -> str:
    cat = re.sub(r'[\r\n\t]+', ' ', str(cat or '')).strip()
    return cat[:60] or DEFAULT_CATEGORY


class Vault:
    def __init__(self, path: pathlib.Path, header: dict, key: bytearray, payload: dict):
        self.path = pathlib.Path(path)
        self.header = header
        self._key = key
        self.data = payload
        self.data.setdefault('entries', [])
        self.data.setdefault('created', now_iso())

    # ---- olustur / ac
    @staticmethod
    def exists(path=None) -> bool:
        return pathlib.Path(path or vault_path()).is_file()

    @classmethod
    def create(cls, pin: str, path=None, bind: bool = True) -> 'Vault':
        err = pin_problem(pin)
        if err:
            raise VaultError(err)
        path = pathlib.Path(path or vault_path())
        if path.exists():
            raise VaultError('Kasa zaten var.')
        header, salt, secret = _new_header(bind)
        key = derive_key(pin, salt, secret)
        v = cls(path, header, key, {'entries': [], 'created': now_iso()})
        v.save()
        return v

    @classmethod
    def open(cls, pin: str, path=None) -> 'Vault':
        path = pathlib.Path(path or vault_path())
        doc = _read_doc(path, FORMAT)
        salt, n, r, p = _kdf_params(doc)
        secret = _unwrap_secret(doc)
        key = derive_key(pin, salt, secret, n, r, p)
        try:
            payload = _decrypt(key, doc)
        except BadPin:
            _wipe(key)
            raise
        header = {k: doc[k] for k in ('format', 'version', 'kdf', 'binding', 'secret')}
        return cls(path, header, key, payload)

    def verify_pin(self, pin: str) -> bool:
        salt, n, r, p = _kdf_params(self.header)
        secret = _unwrap_secret(self.header)
        k = derive_key(pin, salt, secret, n, r, p)
        ok = hmac.compare_digest(bytes(k), bytes(self._key))
        _wipe(k)
        return ok

    def change_pin(self, new_pin: str) -> None:
        err = pin_problem(new_pin)
        if err:
            raise VaultError(err)
        bind = self.header.get('binding') == 'dpapi' or dpapi_available()
        header, salt, secret = _new_header(bind)
        key = derive_key(new_pin, salt, secret)
        old = self._key
        self.header, self._key = header, key
        _wipe(old)
        self.save()

    @property
    def bound(self) -> bool:
        return self.header.get('binding') == 'dpapi'

    def save(self) -> None:
        if self._key is None:
            raise VaultError('Kasa kilitli.')
        self.data['updated'] = now_iso()
        doc = _encrypt(self._key, self.header, self.data)
        _atomic_write_bytes(self.path, json.dumps(doc, indent=1).encode('utf-8'))

    def lock(self) -> None:
        _wipe(self._key)
        self._key = None
        for e in self.data.get('entries', []):
            e['content'] = ''
        self.data = {'entries': []}

    # ---- kayitlar
    @property
    def entries(self) -> list:
        return self.data['entries']

    def get(self, eid: str):
        for e in self.entries:
            if e.get('id') == eid:
                return e
        return None

    def categories(self) -> list:
        cats = {e.get('category') or DEFAULT_CATEGORY for e in self.entries}
        return sorted(cats, key=lambda c: (c != DEFAULT_CATEGORY, c.casefold()))

    def unique_name(self, name: str, category: str, exclude_id: str = None) -> str:
        name, category = _clean_name(name), _clean_cat(category)
        taken = {e['name'].casefold() for e in self.entries
                 if (e.get('category') or DEFAULT_CATEGORY) == category and e.get('id') != exclude_id}
        if name.casefold() not in taken:
            return name
        i = 2
        while ('%s (%d)' % (name, i)).casefold() in taken:
            i += 1
        return '%s (%d)' % (name, i)

    def add(self, name: str, content: str = '', category: str = DEFAULT_CATEGORY, source: str = '') -> dict:
        category = _clean_cat(category)
        t = now_iso()
        e = {'id': uuid.uuid4().hex, 'name': self.unique_name(name, category), 'category': category,
             'content': str(content or ''), 'created': t, 'updated': t, 'source': str(source or '')[:260]}
        self.entries.append(e)
        return e

    def update(self, eid: str, **fields) -> dict:
        e = self.get(eid)
        if e is None:
            raise VaultError('Kayıt bulunamadı.')
        changed = False
        if 'category' in fields:
            cat = _clean_cat(fields['category'])
            if cat != e.get('category'):
                e['category'] = cat
                e['name'] = self.unique_name(e['name'], cat, exclude_id=eid)
                changed = True
        if 'name' in fields:
            nm = self.unique_name(fields['name'], e.get('category'), exclude_id=eid)
            if nm != e['name']:
                e['name'] = nm
                changed = True
        if 'content' in fields and fields['content'] != e.get('content'):
            e['content'] = str(fields['content'])
            changed = True
        if changed:
            e['updated'] = now_iso()
        return e

    def rename_category(self, old: str, new: str) -> int:
        new = _clean_cat(new)
        n = 0
        for e in self.entries:
            if (e.get('category') or DEFAULT_CATEGORY) == old:
                self.update(e['id'], category=new)
                n += 1
        return n

    def delete(self, eid: str) -> bool:
        before = len(self.entries)
        self.data['entries'] = [e for e in self.entries if e.get('id') != eid]
        return len(self.entries) != before

    def search(self, query: str, in_content: bool = True) -> list:
        q = (query or '').strip().casefold()
        if not q:
            return list(self.entries)
        out = []
        for e in self.entries:
            hay = e['name'] + '\n' + (e.get('category') or '')
            if in_content:
                hay += '\n' + e.get('content', '')
            if q in hay.casefold():
                out.append(e)
        return out

    # ---- tasinabilir yedek
    def export_backup(self, path, password: str) -> None:
        if len(password or '') < BACKUP_PASS_MIN:
            raise VaultError('Yedek parolası en az %d karakter olmalı.' % BACKUP_PASS_MIN)
        salt = os.urandom(16)
        header = {'format': BACKUP_FORMAT, 'version': FILE_VERSION,
                  'kdf': {'name': 'scrypt', 'n': KDF_N, 'r': KDF_R, 'p': KDF_P, 'salt': _b64e(salt)},
                  'binding': 'none', 'secret': ''}
        key = derive_key(password, salt)
        doc = _encrypt(key, header, {'entries': self.entries, 'exported': now_iso(), 'app': VERSION})
        _wipe(key)
        _atomic_write_bytes(pathlib.Path(path), json.dumps(doc, indent=1).encode('utf-8'), keep_backup=False)

    def merge_entries(self, entries: list) -> tuple:
        """Yedekteki kayitlari birlestirir. (eklenen, guncellenen) dondurur."""
        added = updated = 0
        for src in entries or []:
            if not isinstance(src, dict) or 'content' not in src:
                continue
            cur = self.get(src.get('id'))
            if cur is None:
                e = self.add(src.get('name', 'Adsız'), src.get('content', ''), src.get('category', DEFAULT_CATEGORY),
                             src.get('source', ''))
                if src.get('id') and re.fullmatch(r'[0-9a-f]{32}', str(src['id'])):
                    e['id'] = src['id']
                e['created'] = str(src.get('created') or e['created'])
                e['updated'] = str(src.get('updated') or e['updated'])
                added += 1
            elif str(src.get('updated', '')) > str(cur.get('updated', '')):
                cur['content'] = str(src.get('content', ''))
                cur['category'] = _clean_cat(src.get('category'))
                cur['name'] = self.unique_name(src.get('name', cur['name']), cur['category'], exclude_id=cur['id'])
                cur['updated'] = str(src.get('updated'))
                updated += 1
        return added, updated


def read_backup(path, password: str) -> list:
    doc = _read_doc(pathlib.Path(path), BACKUP_FORMAT)
    salt, n, r, p = _kdf_params(doc)
    key = derive_key(password, salt, b'', n, r, p)
    try:
        payload = _decrypt(key, doc)
    except BadPin:
        raise BadPin('Yedek parolası hatalı.')
    finally:
        _wipe(key)
    entries = payload.get('entries')
    if not isinstance(entries, list):
        raise VaultError('Yedek içeriği bozuk.')
    return entries


# --------------------------------------------------------------------------- ice aktarma
def decode_text(raw: bytes):
    """Metin dosyasini cozer; ikili gorunuyorsa None."""
    if raw.startswith(b'\xef\xbb\xbf'):
        return raw[3:].decode('utf-8', errors='replace')
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        try:
            return raw.decode('utf-16')
        except UnicodeDecodeError:
            return None
    if b'\x00' in raw[:8192]:
        return None
    for enc in ('utf-8', 'cp1254'):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode('latin-1')


def collect_files(paths) -> list:
    """Birakilan yollar -> [(dosya, kategori_onerisi|None)]. Klasorler (en fazla 4 seviye) taranir."""
    out = []
    seen = set()
    for raw in paths:
        p = pathlib.Path(raw)
        if p.is_file():
            items = [(p, None)]
        elif p.is_dir():
            items = []
            base_depth = len(p.parts)
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('node_modules', '__pycache__')]
                if len(pathlib.Path(root).parts) - base_depth >= 4:
                    dirs[:] = []
                for fn in sorted(files):
                    items.append((pathlib.Path(root) / fn, p.name))
                    if len(items) >= MAX_IMPORT_FILES:
                        break
                if len(items) >= MAX_IMPORT_FILES:
                    break
        else:
            continue
        for fp, cat in items:
            key = str(fp.resolve()).casefold()
            if key not in seen:
                seen.add(key)
                out.append((fp, cat))
            if len(out) >= MAX_IMPORT_FILES:
                return out
    return out


def read_text_file(path):
    """(metin, hata) dondurur."""
    p = pathlib.Path(path)
    try:
        size = p.stat().st_size
    except OSError as e:
        return None, 'okunamadı (%s)' % e.strerror
    if size > MAX_IMPORT_BYTES:
        return None, 'çok büyük (> %d MB)' % (MAX_IMPORT_BYTES // (1024 * 1024))
    try:
        raw = p.read_bytes()
    except OSError as e:
        return None, 'okunamadı (%s)' % e.strerror
    text = decode_text(raw)
    if text is None:
        return None, 'metin dosyası değil'
    return text.replace('\r\n', '\n').replace('\r', '\n'), None


def entry_name_for(path) -> str:
    p = pathlib.Path(path)
    if p.name.startswith('.') and p.name.count('.') == 1:      # .env, .npmrc
        return p.name
    if p.suffix.lower() in ('.txt', '.text', '.md', '.log', ''):
        return p.stem or p.name
    return p.name                                                # openai.json, id_rsa.pem


def parse_password_csv(text: str) -> list:
    """Tarayici sifre CSV'sini (Edge/Chrome: name,url,username,password; Firefox/Bitwarden benzeri) cozer.

    [{'name','url','username','password','note'}] dondurur. Parolasi ve kullanicisi bos satirlar atlanir.
    """
    import csv
    import io
    text = (text or '').lstrip('﻿')
    try:
        sample = text[:4096]
        dialect = csv.Sniffer().sniff(sample, delimiters=',;\t') if sample.strip() else csv.excel
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    if not reader.fieldnames:
        return []
    cols = {(h or '').strip().lower(): h for h in reader.fieldnames}

    def pick(*names):
        for n in names:
            if n in cols:
                return cols[n]
        return None

    c_url = pick('url', 'login_uri', 'web site', 'website', 'hostname', 'login uri')
    c_user = pick('username', 'login_username', 'user', 'login', 'email', 'username/email')
    c_pass = pick('password', 'login_password', 'pass', 'pwd')
    c_name = pick('name', 'title', 'display name')
    c_note = pick('note', 'notes', 'comment', 'extra')
    if c_pass is None and c_user is None:
        return []
    out = []
    for row in reader:
        def g(col):
            return (row.get(col) or '').strip() if col else ''
        url, user, pw = g(c_url), g(c_user), g(c_pass)
        if not pw and not user:
            continue
        name = g(c_name)
        if not name:
            name = _host_label(url) or user or 'Parola'
        out.append({'name': name, 'url': url, 'username': user, 'password': pw, 'note': g(c_note)})
    return out


def _host_label(url: str) -> str:
    from urllib.parse import urlsplit
    if not url:
        return ''
    try:
        host = urlsplit(url if '//' in url else '//' + url).hostname or ''
    except ValueError:
        host = ''
    host = re.sub(r'^www\.', '', host or '', flags=re.I)
    return host or url[:60]


def credential_text(rec: dict) -> str:
    """CSV satirini kasa icerigine cevirir (maskeleme ve 'degeri kopyala' ile uyumlu bicim)."""
    lines = []
    if rec.get('url'):
        lines.append('url: %s' % rec['url'])
    if rec.get('username'):
        lines.append('username: %s' % rec['username'])
    lines.append('password = %s' % rec.get('password', ''))
    if rec.get('note'):
        lines.append('')
        lines.append('note: %s' % rec['note'])
    return '\n'.join(lines)


RUNNABLE_EXT = {'.py': 'Python', '.pyw': 'Python', '.ps1': 'PowerShell', '.bat': 'cmd', '.cmd': 'cmd'}


def runnable_ext(entry: dict):
    """Kaydin calistirilabilir turu (.py/.ps1/.bat/.cmd) ya da None. Kaynak/ad uzantisina, sonra shebang'a bakar."""
    for src in (entry.get('source', ''), entry.get('name', '')):
        ext = pathlib.Path(str(src or '')).suffix.lower()
        if ext in RUNNABLE_EXT:
            return ext
    first = (entry.get('content', '') or '').lstrip().split('\n', 1)[0]
    if first.startswith('#!') and 'python' in first.lower():
        return '.py'
    return None


def run_dir() -> pathlib.Path:
    p = data_dir() / 'run'
    p.mkdir(parents=True, exist_ok=True)
    return p


def write_run_script(entry: dict, ext: str) -> pathlib.Path:
    """Kayit icerigini calistirmak icin kullaniciya ozel gecici klasore yazar (CRLF)."""
    import tempfile
    base = re.sub(r'[^\w.-]', '_', entry.get('name') or 'script').strip('_') or 'script'
    if base.lower().endswith(ext):
        base = base[:-len(ext)] or 'script'
    content = (entry.get('content', '') or '').replace('\r\n', '\n')
    if IS_WIN:
        content = content.replace('\n', '\r\n')
    fd, path = tempfile.mkstemp(prefix=base + '-', suffix=ext, dir=str(run_dir()))
    with os.fdopen(fd, 'w', encoding='utf-8', newline='') as f:
        f.write(content)
    return pathlib.Path(path)


def _powershell_path() -> str:
    root = os.environ.get('SystemRoot', r'C:\Windows')
    return str(pathlib.Path(root) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe')


def find_python() -> str:
    """Betik calistirmak icin bir Python yorumlayicisi bulur (py launcher / PATH). Bulamazsa ''."""
    import shutil
    for name in ('py', 'python', 'python3'):
        exe = shutil.which(name)
        if exe:
            return exe
    return ''


def run_argv(ext: str, script_path) -> list:
    """Verilen tur icin calistirma komutu. Python yoksa RuntimeError."""
    p = str(script_path)
    if ext in ('.bat', '.cmd'):
        return [os.environ.get('ComSpec', r'C:\Windows\System32\cmd.exe'), '/c', p]
    if ext == '.ps1':
        return [_powershell_path(), '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', p]
    if ext in ('.py', '.pyw'):
        py = find_python()
        if not py:
            raise RuntimeError('Python bulunamadı. python.org\'dan kurup tekrar deneyin.')
        return [py, p]
    raise RuntimeError('Çalıştırılamayan tür: %s' % ext)


def run_scrub_env() -> dict:
    """Alt surece PyInstaller onefile ic degiskenlerini gecirme."""
    out = {k: v for k, v in os.environ.items() if not k.upper().startswith(('_PYI_', '_MEIPASS'))}
    out['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
    return out


def secure_delete(path) -> bool:
    """Ustune rastgele veri yazip siler. SSD/bulut klasorlerinde kurtarilamazlik garanti edilmez."""
    p = pathlib.Path(path)
    try:
        size = p.stat().st_size
        with open(p, 'r+b') as f:
            remaining = size
            while remaining > 0:
                chunk = min(remaining, 1024 * 1024)
                f.write(os.urandom(chunk))
                remaining -= chunk
            f.flush()
            os.fsync(f.fileno())
        p.unlink()
        return True
    except OSError:
        try:
            p.unlink()
            return True
        except OSError:
            return False


# --------------------------------------------------------------------------- metin yardimcilari
_KV = re.compile(r'^(\s*(?:export\s+)?[^\s:=#][^:=]{0,80}?\s*[:=]\s*)(.*)$')
MASK = '•'


def _mask_value(v: str) -> str:
    if not v.strip():
        return v
    return MASK * min(max(len(v.strip()), 6), 24)


def mask_text(text: str) -> str:
    """Anahtar adlarini birakir, degerleri gizler; anahtar-deger olmayan satirlari tamamen gizler."""
    out = []
    for line in (text or '').split('\n'):
        s = line.strip()
        if not s:
            out.append(line)
            continue
        if (s.startswith('[') and s.endswith(']') and len(s) <= 60) or \
                (s.startswith(('#', '//', ';')) and ':' not in s and '=' not in s and len(s) <= 60):
            out.append(line)                      # kisa yorum / bolum basligi
            continue
        m = _KV.match(line)
        if m and not re.match(r'^\s*https?://', line, re.I):
            out.append(m.group(1) + _mask_value(m.group(2)))
        else:
            lead = line[:len(line) - len(line.lstrip())]
            out.append(lead + _mask_value(s))
    return '\n'.join(out)


def line_value(line: str) -> str:
    """Kopyalanacak deger: 'ANAHTAR = deger' ise deger, degilse satirin kendisi (tirnaklar ayiklanir)."""
    s = (line or '').strip()
    m = _KV.match(s)
    if m and not re.match(r'^https?://', s, re.I):
        s = m.group(2).strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in '"\'`':
        s = s[1:-1]
    return s


# --------------------------------------------------------------------------- otomatik doldurma
_USER_KEYS = ('username', 'user', 'login', 'email', 'e-mail', 'mail', 'kullanici', 'kullanıcı', 'kullanici adi',
              'kullanıcı adı', 'kullanici_adi', 'hesap', 'account', 'uid')
_PASS_KEYS = ('password', 'pass', 'passwd', 'pwd', 'sifre', 'şifre', 'parola', 'secret', 'token', 'api_key',
              'apikey', 'api key', 'key', 'anahtar')
_URL_KEYS = ('url', 'uri', 'site', 'host', 'sunucu', 'adres', 'link', 'website')


def _fold(s: str) -> str:
    return (s or '').replace('İ', 'i').replace('I', 'ı').casefold().replace('ı', 'i').strip()


def parse_credentials(text: str) -> dict:
    """Kayit metninden {'username','password','url'} cikarir. Anahtar yoksa tek satirlik icerik sifre sayilir."""
    out = {'username': '', 'password': '', 'url': ''}
    plain = []
    uk = {_fold(k) for k in _USER_KEYS}
    pk = {_fold(k) for k in _PASS_KEYS}
    rk = {_fold(k) for k in _URL_KEYS}
    for line in (text or '').split('\n'):
        s = line.strip()
        if not s or s.startswith(('#', '//', ';')):
            continue
        m = _KV.match(line)
        if m and not re.match(r'^https?://', s, re.I):
            key = _fold(re.sub(r'^\s*export\s+', '', m.group(1)).rstrip(' :=\t'))
            val = line_value(line)
            if key in uk and not out['username']:
                out['username'] = val
            elif key in pk and not out['password']:
                out['password'] = val
            elif key in rk and not out['url']:
                out['url'] = val
            continue
        plain.append(line_value(line))
    if not out['password'] and not out['username'] and len(plain) == 1:
        out['password'] = plain[0]
    return out


def autotype_rank(title: str, entries) -> list:
    """Pencere basligina gore kayitlari siralar (eslesenler once). Eslesme: ad/url/kategori kelimeleri baslikta gecer."""
    t = _fold(title)
    scored = []
    for e in entries:
        score = 0
        name = _fold(e.get('name', ''))
        words = [w for w in re.split(r'[^0-9a-zA-Zçğıöşüİ]+', name) if len(w) >= 3]
        if name and name in t:
            score += 10
        score += sum(2 for w in words if w in t)
        host = _fold(_host_label(parse_credentials(e.get('content', '')).get('url', '')) or '')
        parts = host.split('.')
        if len(parts) >= 2 and not host.replace('.', '').isdigit():
            host = parts[-2] if len(parts[-1]) > 1 else host
        if host and len(host) >= 3 and host in t:
            score += 6
        scored.append((-score, _fold(e.get('name', '')), e))
    scored.sort(key=lambda x: (x[0], x[1]))
    return [e for _, _, e in scored]


def autotype_sequence(creds: dict, enter: bool = True) -> list:
    """Yazma adimlari: kullanici adi, Tab, sifre, (Enter). Sadece sifre varsa yalniz sifre."""
    seq = []
    if creds.get('username'):
        seq.append(('text', creds['username']))
        if creds.get('password'):
            seq.append(('key', 'tab'))
    if creds.get('password'):
        seq.append(('text', creds['password']))
    if seq and enter:
        seq.append(('key', 'enter'))
    return seq
