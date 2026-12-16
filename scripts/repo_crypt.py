#!/usr/bin/env python3
"""Прозрачное шифрование репозитория (v2). Репозиторий можно держать ПУБЛИЧНЫМ: в git лежит шифртекст, ключ — только в секрете.

Как работает. git-фильтры (.gitattributes): при `git add` файл шифруется (clean), при checkout — расшифровывается (smudge).
Шифруется ВСЁ, кроме загрузчика (OPEN): .github/, этот скрипт, .gitattributes, .gitignore, README.md, LICENSE.
То есть промпты, код сцен, инструкции, данные, картинки — всё закрыто.

Отличия от схемы utub (разбор 16.12 — дыры, которые здесь закрыты):
  1. Шифртекст привязан к пути файла (путь лежит внутри шифртекста и сверяется): файл нельзя подменить шифртекстом другого.
  2. Длина выравнивается до 256 байт (bucket): по размеру шифртекста не угадать короткие файлы (квоты, флаги, id).
  3. Версия формата и id ключа в заголовке (RCRYPT2 + 4 байта отпечатка ключа): ротация ключа без путаницы.
  4. Нет «открытых старых версий»: публиковать можно только новую историю (см. `fresh-history`) — старые коммиты с открытым
     текстом остаются в закрытой копии репозитория.
  5. `audit` — проверка перед публикацией: все файлы, кроме OPEN, зашифрованы в индексе и во ВСЕЙ истории ветки; в открытых
     файлах нет похожих на ключи строк.
  6. Ключ не держится файлом на раннере дольше нужного: `unlock` берёт его из окружения и не пишет на диск; фильтр в шагах без
     ключа не нужен (git add делается только в шаге сохранения, куда ключ передаётся снова).

Шифр: AES-256-SIV (детерминированный: одинаковый файл → одинаковый шифртекст, git не видит ложных изменений). Детерминизм
раскрывает лишь «этот файл не менялся / два файла одинаковы» — без ключа содержимое не узнать.

Ключ: REPO_CRYPT_KEY (base64, 32 байта; в GitHub — секрет REPO_CRYPT_KEY) или файл .secrets/repo_crypt.key (в .gitignore).
  repo_crypt.py keygen | export-key [--clip] | passgen | export-pass [--clip]
  repo_crypt.py setup              подключить фильтры в этом клоне + записать .gitattributes
  repo_crypt.py unlock             облако: подключить фильтры и расшифровать рабочие файлы (ключ из окружения)
  repo_crypt.py status [--ref R]   какие файлы лежат в git открытыми, хотя должны быть зашифрованы (код 1, если есть)
  repo_crypt.py audit              status по всей истории ветки + поиск ключей в открытых файлах (перед публикацией)
  repo_crypt.py gen-attributes
  repo_crypt.py pack ZIP FILES…    архив артефактов с паролем ARTIFACT_PASSWORD (AES-256 zip)
  repo_crypt.py clean|smudge|textconv|merge …   служебные команды git
"""
import argparse
import base64
import fnmatch
import glob
import hashlib
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAGIC = b"\x00RCRYPT2\x00"
FILTER = "repocrypt"
SECRETS_DIR = ROOT / ".secrets"
BUCKET = 256
TEXT_SUFFIXES = {".json", ".md", ".csv", ".txt", ".log", ".yml", ".yaml", ".tsv", ".html", ".py", ".ts", ".tsx", ".mjs", ".js"}
# ОТКРЫТО только то, без чего облако не может начать (загрузчик). Всё остальное — шифруется.
OPEN = (".github/**", "scripts/repo_crypt.py", ".gitattributes", ".gitignore", "README.md", "LICENSE", "**/.gitkeep")
# похоже на ключ/токен — для audit открытых файлов
KEYLIKE = re.compile(rb"(sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}|gh[pousr]_[A-Za-z0-9]{30,}|"
                     rb"EAA[A-Za-z0-9]{60,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9-]{20,})")


class CryptError(RuntimeError):
    pass


def norm(path):
    p = str(path).replace("\\", "/")
    return p[2:] if p.startswith("./") else p


def is_open(path):
    p = norm(path)
    for pat in OPEN:
        if pat.endswith("/**") and not pat.startswith("**"):
            if p.startswith(pat[:-2]):
                return True
        elif pat.startswith("**/"):
            if fnmatch.fnmatch(p.rsplit("/", 1)[-1], pat[3:]):
                return True
        elif fnmatch.fnmatch(p, pat):
            return True
    return False


def protected(path):
    return not is_open(path)


# ---------- ключ ----------
def key_file():
    return Path(os.environ.get("REPO_CRYPT_KEY_FILE") or SECRETS_DIR / "repo_crypt.key")


def pass_file():
    return Path(os.environ.get("ARTIFACT_PASSWORD_FILE") or SECRETS_DIR / "artifact_password")


def load_master(required=True):
    raw = os.environ.get("REPO_CRYPT_KEY", "").strip()
    if not raw:
        f = key_file()
        raw = f.read_text(encoding="ascii").strip() if f.exists() else ""
    if not raw:
        if required:
            raise CryptError("нет ключа шифрования: секрет REPO_CRYPT_KEY (облако) или scripts/repo_crypt.py keygen (локально)")
        return None
    try:
        key = base64.b64decode(raw, validate=True)
    except (ValueError, TypeError):
        raise CryptError("ключ шифрования испорчен: это не base64") from None
    if len(key) != 32:
        raise CryptError(f"ключ шифрования должен быть 32 байта, а не {len(key)}")
    return key


def key_id(master):
    return hashlib.sha256(b"repo-crypt key id" + master).digest()[:4]


_CIPHERS = {}


def cipher(master):
    if master in _CIPHERS:
        return _CIPHERS[master]
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESSIV
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    except ImportError:
        raise CryptError("не установлен пакет cryptography (python -m pip install cryptography)") from None
    c = AESSIV(HKDF(algorithm=hashes.SHA512(), length=64, salt=None, info=b"repo-crypt v2 aes-siv").derive(master))
    _CIPHERS[master] = c
    return c


def is_encrypted(data):
    return data.startswith(MAGIC)


def pad(data):
    n = len(data) + 1
    return data + b"\x80" + b"\x00" * ((-n) % BUCKET)


def unpad(data):
    i = data.rfind(b"\x80")
    if i < 0 or data[i + 1:].strip(b"\x00"):
        raise CryptError("испорчено выравнивание")
    return data[:i]


def encrypt(data, master, path):
    if is_encrypted(data):
        return data
    body = norm(path).encode("utf-8") + b"\x00" + data  # путь — внутри шифртекста (не виден), сверяется при расшифровке
    return MAGIC + key_id(master) + cipher(master).encrypt(pad(body), [b"repo-crypt-v2"])


def decrypt(data, master, path=None):
    """path=None — без сверки пути (только показ diff); во всех остальных случаях путь обязан совпасть."""
    if not is_encrypted(data):
        return data
    body = data[len(MAGIC):]
    if body[:4] != key_id(master):
        raise CryptError(f"{norm(path or '?')}: зашифрован другим ключом")
    try:
        plain = unpad(cipher(master).decrypt(body[4:], [b"repo-crypt-v2"]))
    except CryptError:
        raise
    except Exception:  # noqa: BLE001
        raise CryptError(f"{norm(path or '?')}: не расшифровать — ключ не тот или файл повреждён") from None
    stored, _, content = plain.partition(b"\x00")
    if path is not None and stored.decode("utf-8", "replace") != norm(path):
        raise CryptError(f"{norm(path)}: шифртекст от другого файла ({stored.decode('utf-8', 'replace')}) — подмена")
    return content


def normalize(data, path):
    if Path(str(path)).suffix.lower() in TEXT_SUFFIXES and b"\r\n" in data:
        return data.replace(b"\r\n", b"\n")
    return data


# ---------- git ----------
def git(*args, cwd=None, check=True, data=None):
    r = subprocess.run(["git", *args], cwd=cwd or ROOT, capture_output=True, input=data)
    if check and r.returncode != 0:
        raise CryptError(f"git {args[0]}: {r.stderr.decode('utf-8', 'replace').strip()[-300:]}")
    return r


def attributes_text():
    lines = ["# Создано scripts/repo_crypt.py gen-attributes — не править руками. Всё шифруется, кроме загрузчика (OPEN в скрипте).",
             f"* filter={FILTER} diff={FILTER} merge={FILTER} -text"]
    for pat in OPEN:
        # без «/» в начале git применил бы маску «README.md» на любой глубине, а скрипт считает открытым только корень
        anchored = pat if pat.startswith("**") else "/" + pat
        lines.append(f"{anchored} -filter -diff -merge")
    return "\n".join(lines) + "\n"


def setup_filters():
    py = Path(sys.executable).absolute().as_posix()  # не resolve(): иначе venv подменится системным python
    q = lambda s: f'"{s}"' if " " in s else s  # noqa: E731
    me = "scripts/repo_crypt.py"
    for k, v in ((f"filter.{FILTER}.clean", f"{q(py)} {me} clean %f"), (f"filter.{FILTER}.smudge", f"{q(py)} {me} smudge %f"),
                 (f"filter.{FILTER}.required", "true"), (f"diff.{FILTER}.textconv", f"{q(py)} {me} textconv"),
                 (f"merge.{FILTER}.name", "слияние зашифрованных файлов"),
                 (f"merge.{FILTER}.driver", f"{q(py)} {me} merge %O %A %B %P")):
        git("config", "--local", k, v)


def tracked():
    out = git("ls-files", "-z").stdout.decode("utf-8", "surrogateescape")
    return [p for p in out.split("\0") if p]


def cmd_gen_attributes(_a):
    (ROOT / ".gitattributes").write_text(attributes_text(), encoding="utf-8", newline="\n")
    print("Записан .gitattributes")


def cmd_setup(_a):
    load_master()
    cmd_gen_attributes(_a)
    setup_filters()
    print("Фильтры шифрования подключены в этом клоне.")


def cmd_unlock(_a):
    try:
        master = load_master()
        setup_filters()
        n = 0
        for rel in tracked():
            if not protected(rel):
                continue
            f = ROOT / rel
            try:
                data = f.read_bytes()
            except OSError:
                continue
            if is_encrypted(data):
                f.write_bytes(decrypt(data, master, rel))
                n += 1
        git("update-index", "-q", "--really-refresh", check=False)
    except CryptError as e:
        print(f"::error title=Расшифровка не удалась::{e}", flush=True)
        return 1
    print(f"Репозиторий расшифрован: файлов {n}.")
    return 0


def blob(spec):
    r = git("cat-file", "blob", spec, check=False)
    return r.stdout if r.returncode == 0 else None


def status_problems(ref=None):
    if ref:
        names = git("ls-tree", "-r", "-z", "--name-only", ref).stdout.decode("utf-8", "surrogateescape").split("\0")
    else:
        names = tracked()
    bad = []
    for rel in names:
        if rel and protected(rel):
            b = blob(f"{ref}:{rel}" if ref else f":{rel}")
            if b is not None and not is_encrypted(b):
                bad.append(rel)
    return bad


def cmd_status(a):
    bad = status_problems(a.ref)
    if bad:
        print(f"ОТКРЫТЫХ файлов, которые должны быть зашифрованы: {len(bad)}")
        for p in bad[:30]:
            print("  " + p)
        return 1
    print("Всё, кроме загрузчика, лежит в git зашифрованным.")
    return 0


def cmd_audit(a):
    """Перед публикацией: каждый коммит ветки — без открытых защищённых файлов; открытые файлы — без ключей."""
    ref = a.ref or "HEAD"
    commits = git("rev-list", ref).stdout.decode().split()
    bad_commits = {}
    seen = set()
    for c in commits:
        out = git("ls-tree", "-r", "-z", c).stdout.decode("utf-8", "surrogateescape").split("\0")
        for line in out:
            if not line:
                continue
            meta, rel = line.split("\t", 1)
            sha = meta.split()[2]
            if (sha, rel) in seen:
                continue
            seen.add((sha, rel))
            data = blob(sha) or b""
            if protected(rel) and not is_encrypted(data):
                bad_commits.setdefault(c[:9], []).append(rel)
            if not protected(rel) and KEYLIKE.search(data):
                bad_commits.setdefault(c[:9], []).append(f"{rel}  ← похоже на ключ/токен")
    msgs = git("log", "--format=%s", ref).stdout.decode("utf-8", "replace")
    if KEYLIKE.search(msgs.encode()):
        bad_commits.setdefault("messages", []).append("в сообщениях коммитов похоже на ключ")
    print(f"коммитов проверено: {len(commits)}")
    if bad_commits:
        print(f"НЕЛЬЗЯ ПУБЛИКОВАТЬ: коммитов с открытыми данными: {len(bad_commits)}")
        for c, files in list(bad_commits.items())[:10]:
            print(f"  {c}: {', '.join(files[:5])}{' …' if len(files) > 5 else ''}")
        return 1
    print("Можно публиковать: вся история зашифрована, ключей в открытых файлах нет.")
    return 0


# ---------- ключи и пароли ----------
def write_secret(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    old = os.umask(0o077)
    try:
        path.write_text(text, encoding="ascii")
    finally:
        os.umask(old)


def to_clipboard(text):
    for c in (["pbcopy"], ["clip"], ["xclip", "-selection", "clipboard"]):
        try:
            if subprocess.run(c, input=text.encode("utf-8"), capture_output=True).returncode == 0:
                return True
        except OSError:
            continue
    return False


def export(value, clip, what):
    if clip:
        if to_clipboard(value):
            print(f"{what} скопирован в буфер обмена (на экран не выводился).")
            return 0
        print("Буфер обмена недоступен.", file=sys.stderr)
        return 1
    sys.stdout.write(value + "\n")  # только для конвейера: … | gh secret set ИМЯ
    return 0


def cmd_keygen(_a):
    f = key_file()
    if f.exists():
        print("Ключ уже есть (не перезаписываю).")
        return 0
    write_secret(f, base64.b64encode(secrets.token_bytes(32)).decode("ascii") + "\n")
    print(f"Ключ создан: {f}. Без него файлы не открыть — сделайте копию в надёжном месте.")
    return 0


def cmd_passgen(_a):
    f = pass_file()
    if f.exists():
        print("Пароль уже есть (не перезаписываю).")
        return 0
    write_secret(f, secrets.token_urlsafe(32) + "\n")
    print(f"Пароль архивов создан: {f}.")
    return 0


def load_password():
    pw = os.environ.get("ARTIFACT_PASSWORD", "").strip()
    if not pw and pass_file().exists():
        pw = pass_file().read_text(encoding="ascii").strip()
    if not pw:
        raise CryptError("нет пароля архивов (секрет ARTIFACT_PASSWORD)")
    return pw


def cmd_pack(a):
    """AES-256 zip с паролем: артефакты публичного репозитория скачивает кто угодно — без пароля внутри только шум."""
    try:
        import pyzipper
    except ImportError:
        raise CryptError("нужен пакет pyzipper") from None
    files = sorted({f for pat in a.files for f in glob.glob(pat, recursive=True) if Path(f).is_file()})
    Path(a.zip).parent.mkdir(parents=True, exist_ok=True)
    with pyzipper.AESZipFile(a.zip, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(load_password().encode())
        for f in files:
            z.write(f, f)
    print(f"архив: {len(files)} файлов")
    return 0


# ---------- фильтр git ----------
def cmd_clean(a):
    data = sys.stdin.buffer.read()
    sys.stdout.buffer.write(data if is_encrypted(data) else encrypt(normalize(data, a.path), load_master(), a.path))
    return 0


def cmd_smudge(a):
    data = sys.stdin.buffer.read()
    master = load_master(required=False)
    sys.stdout.buffer.write(decrypt(data, master, a.path) if master is not None and is_encrypted(data) else data)
    return 0


def merge_plain(base, ours, theirs):
    if any(b"\x00" in x[:8192] for x in (base, ours, theirs)):
        if ours == base or ours == theirs:
            return theirs, True
        return ours, theirs == base
    with tempfile.TemporaryDirectory() as d:
        files = []
        for name, data in (("ours", ours), ("base", base), ("theirs", theirs)):
            f = Path(d) / name
            f.write_bytes(data)
            files.append(str(f))
        r = subprocess.run(["git", "merge-file", "-p", "-L", "ours", "-L", "base", "-L", "theirs", *files], capture_output=True)
        if r.returncode < 0 or r.returncode > 127:
            raise CryptError("git merge-file не сработал")
        return r.stdout, r.returncode == 0


def cmd_merge(a):
    master = load_master()
    base, ours, theirs = (decrypt(Path(p).read_bytes(), master, a.path) for p in (a.base, a.ours, a.theirs))
    merged, ok = merge_plain(base, ours, theirs)
    Path(a.ours).write_bytes(encrypt(merged, master, a.path))
    return 0 if ok else 1


def cmd_textconv(a):
    data = Path(a.path).read_bytes()
    master = load_master(required=False)
    sys.stdout.buffer.write(decrypt(data, master) if master is not None and is_encrypted(data) else data)
    return 0


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("keygen", "passgen", "setup", "unlock", "gen-attributes"):
        sub.add_parser(name)
    for name in ("export-key", "export-pass"):
        sub.add_parser(name).add_argument("--clip", action="store_true")
    for name in ("status", "audit"):
        sub.add_parser(name).add_argument("--ref")
    for name in ("clean", "smudge", "textconv"):
        sub.add_parser(name).add_argument("path", nargs="?", default="")
    mg = sub.add_parser("merge")
    for name in ("base", "ours", "theirs", "path"):
        mg.add_argument(name)
    pk = sub.add_parser("pack")
    pk.add_argument("zip")
    pk.add_argument("files", nargs="+")
    a = ap.parse_args(argv)
    cmds = {"keygen": cmd_keygen, "passgen": cmd_passgen, "setup": cmd_setup, "unlock": cmd_unlock, "gen-attributes": cmd_gen_attributes,
            "status": cmd_status, "audit": cmd_audit, "clean": cmd_clean, "smudge": cmd_smudge, "textconv": cmd_textconv,
            "merge": cmd_merge, "pack": cmd_pack,
            "export-key": lambda x: export(base64.b64encode(load_master()).decode("ascii"), x.clip, "Ключ"),
            "export-pass": lambda x: export(load_password(), x.clip, "Пароль")}
    try:
        return cmds[a.cmd](a) or 0
    except CryptError as e:
        print(f"ОШИБКА: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
