#!/usr/bin/env python3
"""
Secret Sweep: check a project before you make it public.

Finds API keys, passwords and private keys, files that should never be published
(.env, SSH keys, databases), your real name, email or computer username in files
and git history, and GPS locations hidden in photos.

    python secret_sweep.py                 check the current folder
    python secret_sweep.py path/to/project
    python secret_sweep.py --history       also check every old commit
    python secret_sweep.py --name "Jane Doe" --name janedoe   look for words you never want public
    python secret_sweep.py --install-hook  check automatically before every commit

Reads files only. Nothing is changed or sent anywhere. No installs needed (Python 3.8+).
MIT License, Carr-Sec. https://github.com/Carr-Sec/secret-sweep
"""
import argparse, fnmatch, json, os, re, struct, subprocess, sys

# ------------------------------------------------------------------ patterns
SECRETS = [
    (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----", "Private key"),
    (r"sk-ant-[A-Za-z0-9_-]{20,}", "Anthropic API key"),
    (r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}", "OpenAI API key"),
    (r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}", "GitHub token"),
    (r"glpat-[A-Za-z0-9_-]{20,}", "GitLab token"),
    (r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])", "AWS access key"),
    (r"xox[abposr]-[0-9A-Za-z-]{10,}", "Slack token"),
    (r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", "Slack webhook"),
    (r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", "Discord webhook"),
    (r"AIza[0-9A-Za-z_-]{35}", "Google API key"),
    (r"(?:sk|rk)_live_[0-9A-Za-z]{20,}", "Stripe secret key"),
    (r"whsec_[A-Za-z0-9]{24,}", "Stripe webhook secret"),
    (r"npm_[A-Za-z0-9]{36}", "npm token"),
    (r"hf_[A-Za-z0-9]{30,}", "Hugging Face token"),
    (r"(?:ntn|secret)_[A-Za-z0-9]{40,}", "Notion token"),
    (r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}", "SendGrid key"),
    (r"(?<![A-Za-z0-9])[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}", "Discord bot token"),
    (r"\d{8,10}:AA[A-Za-z0-9_-]{33}", "Telegram bot token"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "Login token (JWT)"),
    (r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/'\"]+:[^\s@/'\"]+@[^\s'\"]+", "Database password in a link"),
]
SECRETS = [(re.compile(p), l) for p, l in SECRETS]
ASSIGN = re.compile(r"""(?i)\b([A-Za-z0-9_]*(?:api[_-]?key|secret|token|passwd|password|pwd|private[_-]?key|access[_-]?key|client[_-]?secret|auth)[A-Za-z0-9_]*)\b["']?\s*[:=]\s*["']([^"'\s]{12,})["']""")
PLACEHOLDER = re.compile(r"(?i)^(?:<.*>|\$\{.*\}|\{\{.*\}\}|%.*%|your[_-].*|.*(?:xxxx|\*\*\*\*|example|placeholder|changeme|replace|dummy|sample|fake|test|redacted).*|process\.env.*|os\.environ.*|env\(.*|import\.meta\.env.*)$")
ENV_REF = re.compile(r"^\$[A-Za-z_{]|^%[A-Za-z_]+%$")
USER_PATH = re.compile(r"(?:[A-Za-z]:\\\\?Users\\\\?|/Users/|/home/)([A-Za-z0-9._-]{2,40})(?=[\\/])")
GENERIC_USERS = {"user", "username", "you", "yourname", "your-name", "name", "me", "runner", "admin", "administrator", "public", "default",
                 "shared", "guest", "ubuntu", "node", "root", "vagrant", "ec2-user", "app", "docker", "travis", "circleci", "jenkins", "example", "john", "jane", "foo", "bar", "dev", "x"}

RISKY_FILES = [
    # (glob, level, why)
    (".env", "high", "Environment file. These usually hold real passwords and API keys."),
    (".env.*", "high", "Environment file. These usually hold real passwords and API keys."),
    ("*.env", "high", "Environment file. These usually hold real passwords and API keys."),
    ("id_rsa", "high", "SSH private key. Whoever has it can log in as you."),
    ("id_dsa", "high", "SSH private key. Whoever has it can log in as you."),
    ("id_ecdsa", "high", "SSH private key. Whoever has it can log in as you."),
    ("id_ed25519", "high", "SSH private key. Whoever has it can log in as you."),
    ("*.pem", "high", "Certificate or key file. Often contains a private key."),
    ("*.key", "high", "Key file."),
    ("*.p12", "high", "Certificate bundle with a private key."),
    ("*.pfx", "high", "Certificate bundle with a private key."),
    ("*.keystore", "high", "App signing keystore."),
    ("*.jks", "high", "Java keystore."),
    ("*.kdbx", "high", "Password manager database."),
    ("credentials.json", "high", "Credentials file (often a Google service account)."),
    ("*service-account*.json", "high", "Cloud service account key."),
    (".npmrc", "medium", "npm settings. Can contain a login token."),
    (".pypirc", "medium", "PyPI settings. Can contain a password."),
    (".netrc", "high", "Saved logins for websites and servers."),
    (".git-credentials", "high", "Saved git passwords."),
    ("*.tfstate", "high", "Terraform state. Contains passwords and keys in plain text."),
    ("*.tfstate.backup", "high", "Terraform state. Contains passwords and keys in plain text."),
    (".bash_history", "high", "Shell history. Often has passwords typed into commands."),
    (".zsh_history", "high", "Shell history. Often has passwords typed into commands."),
    ("*.sqlite", "medium", "Database file. Often holds real user data or test data with real info."),
    ("*.sqlite3", "medium", "Database file. Often holds real user data."),
    ("*.db", "medium", "Database file. Often holds real user data."),
    ("*.sql", "low", "Database dump. Check it doesn't hold real data."),
    ("*.har", "high", "Browser network recording. Contains your cookies and login tokens."),
    (".claude/settings.local.json", "medium", "Your personal Claude Code settings. Not meant to be shared."),
    ("*.log", "low", "Log file. Logs often capture tokens, emails or file paths."),
    (".DS_Store", "low", "Mac folder file. It lists the names of files in that folder, including ones you didn't publish."),
    ("Thumbs.db", "low", "Windows thumbnail cache. Can contain small previews of images in the folder."),
]
SAFE_ENV = re.compile(r"\.(example|sample|template|dist|defaults?)$|\.example\.|example\.env$", re.I)
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", ".next", "dist", "build", ".cache", "target", ".gradle", ".idea", "vendor", ".tox", ".mypy_cache", ".pytest_cache", "Pods"}
TEXT_LIMIT = 2_000_000


def run(cmd, cwd):
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300).stdout
    except Exception:
        return ""


def mask(v):
    v = str(v)
    return "****" if len(v) <= 8 else f"{v[:4]}…{v[-2:]} ({len(v)} chars)"


# ------------------------------------------------------------------ photos
def jpeg_gps(path):
    """Return (lat, lon) if a JPEG holds GPS coordinates, else None."""
    try:
        with open(path, "rb") as f:
            data = f.read(256 * 1024)
        if data[:2] != b"\xff\xd8":
            return None
        i = 2
        while i < len(data) - 4:
            if data[i] != 0xFF:
                return None
            marker, size = data[i + 1], struct.unpack(">H", data[i + 2:i + 4])[0]
            if marker == 0xE1 and data[i + 4:i + 10] == b"Exif\x00\x00":
                t = data[i + 10:i + 2 + size]
                e = "<" if t[:2] == b"II" else ">"
                def u16(o): return struct.unpack(e + "H", t[o:o + 2])[0]
                def u32(o): return struct.unpack(e + "I", t[o:o + 4])[0]
                ifd = u32(4)
                gps = None
                for k in range(u16(ifd)):
                    ent = ifd + 2 + k * 12
                    if u16(ent) == 0x8825:
                        gps = u32(ent + 8)
                if gps is None:
                    return None
                vals = {}
                for k in range(u16(gps)):
                    ent = gps + 2 + k * 12
                    tag, typ, cnt, off = u16(ent), u16(ent + 2), u32(ent + 4), u32(ent + 8)
                    if tag in (1, 3):
                        vals[tag] = chr(t[ent + 8])
                    if tag in (2, 4) and typ == 5 and cnt == 3:
                        r = [u32(off + j * 8) / max(1, u32(off + j * 8 + 4)) for j in range(3)]
                        vals[tag] = r[0] + r[1] / 60 + r[2] / 3600
                if 2 in vals and 4 in vals and (vals[2] or vals[4]):
                    lat = vals[2] * (-1 if vals.get(1) == "S" else 1)
                    lon = vals[4] * (-1 if vals.get(3) == "W" else 1)
                    return round(lat, 5), round(lon, 5)
                return None
            if marker == 0xDA:
                return None
            i += 2 + size
    except Exception:
        return None
    return None


# ------------------------------------------------------------------ scanning
class Sweep:
    def __init__(self, root, names, ignore):
        self.root, self.names, self.ignore = root, [n for n in names if n.strip()], ignore
        self.findings = []
        self.usernames = {}
        self.current = set()
        self.in_history = False

    def add(self, level, title, where, detail, fix):
        self.findings.append({"level": level, "title": title, "where": where, "detail": detail, "fix": fix})

    def ignored(self, rel):
        return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(os.path.basename(rel), g) for g in self.ignore)

    def scan_text(self, rel, text, where=None):
        where = where or rel
        seen = set()
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > 5000:
                line = line[:5000]
            if "secret-sweep: ignore" in line or "secret-sweep:ignore" in line:
                continue
            for rx, label in SECRETS:
                for m in rx.finditer(line):
                    v = m.group(0)
                    if v in seen or (self.in_history and v in self.current):
                        continue
                    if not self.in_history:
                        self.current.add(v)
                    seen.add(v)
                    self.add("high", f"{label} in the code", f"{where}:{lineno}", mask(v) if label != "Private key" else "A private key block.",
                             "Delete it, then make a new key with whoever issued it: once a key has been in a file, treat it as leaked. Load it from an environment variable instead.")
            for m in ASSIGN.finditer(line):
                k, v = m.group(1), m.group(2)
                if v in seen or (self.in_history and v in self.current) or PLACEHOLDER.match(v) or ENV_REF.match(v) or re.fullmatch(r"[a-z]+(?:[_.-][a-z]+)*", v) or re.fullmatch(r"[A-Z_]+", v) or v.startswith(("http://", "https://", "/", "./")):
                    continue
                if not (re.search(r"\d", v) and re.search(r"[A-Za-z]", v)) and len(v) < 20:
                    continue
                seen.add(v)
                if not self.in_history:
                    self.current.add(v)
                self.add("high", f'Possible secret in "{k}"', f"{where}:{lineno}", mask(v),
                         "If it's real, move it to an environment variable and make a new one. If it's a fake for testing, add  # secret-sweep: ignore  to that line.")
            for m in USER_PATH.finditer(line):
                u = m.group(1)
                if u.lower() not in GENERIC_USERS:
                    self.usernames.setdefault(u, f"{where}:{lineno}")
            low = line.lower()
            for n in self.names:
                if n.lower() in low:
                    self.add("high", f'"{n}" appears in a file', f"{where}:{lineno}", "You asked to never publish this.", "Remove it or replace it with your public handle.")

    def files(self):
        git = os.path.isdir(os.path.join(self.root, ".git"))
        if git:
            out = run(["git", "ls-files", "-co", "--exclude-standard", "-z"], self.root)
            return git, [f for f in out.split("\0") if f]
        rels = []
        for d, dirs, fs in os.walk(self.root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            for f in fs:
                rels.append(os.path.relpath(os.path.join(d, f), self.root).replace("\\", "/"))
        return git, rels

    def sweep(self, staged_only=None):
        git, rels = self.files()
        if staged_only is not None:
            rels = [r for r in rels if r in staged_only]
        self.git, self.count = git, len(rels)
        for rel in rels:
            if self.ignored(rel):
                continue
            full = os.path.join(self.root, rel)
            if not os.path.isfile(full):
                continue
            base = os.path.basename(rel)
            for g, lvl, why in RISKY_FILES:
                if fnmatch.fnmatch(base, g) or fnmatch.fnmatch(rel, g):
                    if g.startswith(".env") or g == "*.env":
                        if SAFE_ENV.search(base):
                            break
                    if base.endswith(".pub"):
                        break
                    if g == "*.key" and os.path.getsize(full) > 20000:
                        break
                    if g == ".npmrc" and "_authToken" not in safe_read(full):
                        break
                    if g == ".pypirc" and "password" not in safe_read(full).lower():
                        break
                    self.add(lvl, "File that shouldn't be published", rel, why,
                             f"Add {g if '*' in g else base} to .gitignore{', then run  git rm --cached ' + rel if git else ''}." + (" If it held real keys or passwords, replace them." if lvl == "high" else ""))
                    break
            ext = base.lower().rsplit(".", 1)[-1] if "." in base else ""
            if ext in ("jpg", "jpeg"):
                gps = jpeg_gps(full)
                if gps:
                    self.add("high", "Photo has a GPS location in it", rel, f"Taken at {gps[0]}, {gps[1]}. Anyone who downloads it can see where.",
                             "Re-save it without location data (or run it through PostCheck: carr-sec.github.io/postcheck).")
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > TEXT_LIMIT:
                continue
            text = safe_read(full)
            if text is None or "\0" in text[:4000]:
                continue
            self.scan_text(rel, text)

        if self.usernames:
            u = ", ".join(sorted(self.usernames))
            first = next(iter(self.usernames.values()))
            self.add("medium", "Your computer's username is in your files", first,
                     f"Folder paths like C:\\Users\\{next(iter(self.usernames))}\\ show up ({u}). Usernames are often a real first name.",
                     "Use relative paths, or ~ / %USERPROFILE% instead of the full path.")
        if git:
            self.identity()

    def identity(self):
        email = run(["git", "config", "user.email"], self.root).strip()
        name = run(["git", "config", "user.name"], self.root).strip()
        if email and not email.endswith("noreply.github.com"):
            self.add("medium", "Your next commits will publish your email", "git config",
                     f"{email} is saved on every commit, and anyone can read it on GitHub.",
                     "Use your GitHub no-reply address: git config user.email ID+USERNAME@users.noreply.github.com (find it under GitHub Settings > Emails).")
        log = run(["git", "log", "--all", "--format=%an%x1f%ae%x1f%cn%x1f%ce"], self.root)
        people = {}
        for row in log.splitlines():
            p = row.split("\x1f")
            if len(p) == 4:
                for n, e in ((p[0], p[1]), (p[2], p[3])):
                    people.setdefault((n, e), 0)
                    people[(n, e)] += 1
        emails = sorted({e for (_, e) in people if e and not e.endswith("noreply.github.com") and e != "noreply@github.com"})
        if emails:
            self.add("medium", "Emails in your commit history", "git history",
                     "These are published with your commits: " + ", ".join(emails[:6]) + (" …" if len(emails) > 6 else ""),
                     "For a fresh project, the easy fix is to set the no-reply email and start a new repository. Rewriting history (git filter-repo) also works but is advanced.")
        names = sorted({n for (n, _) in people if n})
        if names and len(names) <= 8:
            self.add("low", "Names on your commits", "git history", ", ".join(names), "Make sure none of these is a real name you'd rather keep private.")
        for n in self.names:
            hits = [k for k in people if n.lower() in (k[0] + " " + k[1]).lower()]
            if hits:
                self.add("high", f'"{n}" is in your commit history', "git history", f"On {sum(people[h] for h in hits)} commit entries.",
                         "Rewrite the history (git filter-repo --mailmap) or start a new repository before publishing.")
        if name and any(n.lower() in name.lower() for n in self.names):
            self.add("high", f'Your git name is set to "{name}"', "git config", "Every new commit will carry it.", 'Change it: git config user.name "YourHandle"')

    def history(self):
        """Look through every commit for secrets that were added and later removed."""
        self.in_history = True
        out = run(["git", "log", "--all", "-p", "--no-color", "-U0", "--no-ext-diff", "--format=@@COMMIT %h"], self.root)
        commit, f, seen = "?", "?", set()
        for line in out.splitlines():
            if line.startswith("@@COMMIT "):
                commit = line[9:].strip()
            elif line.startswith("+++ b/"):
                f = line[6:]
                base = os.path.basename(f)
                for g, lvl, why in RISKY_FILES:
                    if lvl == "high" and (fnmatch.fnmatch(base, g)) and not SAFE_ENV.search(base) and not base.endswith(".pub") and (f, g) not in seen:
                        seen.add((f, g))
                        self.add("high", "Sensitive file in an old commit", f"{f} @ {commit}", why + " Deleting it later doesn't remove it from history.",
                                 "Change any keys it held, then rewrite history (git filter-repo --path " + f + " --invert-paths) or start a new repository.")
                        break
            elif line.startswith("+") and not line.startswith("+++"):
                before = len(self.findings)
                self.scan_text(f, line[1:], where=f"{f} @ commit {commit}")
                for x in self.findings[before:]:
                    if x["title"].endswith("in the code") or x["title"].startswith("Possible secret"):
                        x["title"] = x["title"].replace("in the code", "in an old commit").replace("Possible secret", "Possible secret in an old commit,")
                        x["fix"] = "Change this key now: it's public as soon as the history is. Then rewrite history or start a new repository."


def safe_read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except Exception:
        return None


def dedupe(findings):
    out, seen = [], set()
    for f in findings:
        k = (f["title"], f["where"].split(" @ ")[0].split(":")[0], f["detail"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(out, key=lambda f: order[f["level"]])


HOOK = """#!/bin/sh
# Secret Sweep pre-commit check (https://github.com/Carr-Sec/secret-sweep). Skip once with: git commit --no-verify
"{py}" "{script}" --staged --quiet "$(git rev-parse --show-toplevel)"
"""


def main():
    ap = argparse.ArgumentParser(description="Check a project before you make it public.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--history", action="store_true", help="also check every old commit (slower)")
    ap.add_argument("--name", action="append", default=[], help="a word that must never be published, like your real name (repeatable)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--quiet", action="store_true", help="hide LOW items")
    ap.add_argument("--staged", action="store_true", help="only check files staged for the next commit")
    ap.add_argument("--install-hook", action="store_true", help="run automatically before every commit")
    a = ap.parse_args()
    root = os.path.abspath(a.path)

    names = list(a.name) + [x for x in os.environ.get("SECRET_SWEEP_NAMES", "").split(",") if x.strip()]
    ign_file = os.path.join(root, ".secretsweepignore")
    ignore = [l.strip() for l in open(ign_file, encoding="utf-8") if l.strip() and not l.startswith("#")] if os.path.exists(ign_file) else []

    if a.install_hook:
        hooks = run(["git", "rev-parse", "--git-path", "hooks"], root).strip()
        if not hooks:
            sys.exit("Not a git repository.")
        hp = os.path.join(root, hooks, "pre-commit")
        if os.path.exists(hp) and "Secret Sweep" not in open(hp, encoding="utf-8", errors="replace").read():
            sys.exit(f"There's already a pre-commit hook at {hp}. Add this line to it:\n  python \"{os.path.abspath(__file__)}\" --staged --quiet .")
        with open(hp, "w", newline="\n") as fh:
            fh.write(HOOK.format(py=sys.executable.replace("\\", "/"), script=os.path.abspath(__file__).replace("\\", "/")))
        os.chmod(hp, 0o755)
        print("Installed. Secret Sweep now checks staged files before every commit and stops the commit if it finds a HIGH problem.\n"
              "Tip: put words you never want published in the SECRET_SWEEP_NAMES environment variable, comma-separated.")
        return

    staged = None
    if a.staged:
        staged = set(f for f in run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], root).split("\0") if f)
        if not staged:
            return
    s = Sweep(root, names, ignore)
    s.sweep(staged)
    if a.history and s.git:
        s.history()
    findings = dedupe(s.findings)
    if a.quiet:
        findings = [f for f in findings if f["level"] != "low"]
    if a.staged:
        findings = [f for f in findings if f["where"] not in ("git history",)]
    high = sum(f["level"] == "high" for f in findings)

    if a.json:
        print(json.dumps({"root": root, "files_checked": s.count, "git": s.git, "findings": findings}, indent=2))
        sys.exit(1 if high else 0)

    tty = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    B = (lambda x: f"\033[1m{x}\033[0m") if tty else (lambda x: x)
    D = (lambda x: f"\033[2m{x}\033[0m") if tty else (lambda x: x)
    I = (lambda x: f"\033[7m{x}\033[0m") if tty else (lambda x: x)
    if not (a.staged and not findings):
        print("\n" + B("SECRET SWEEP") + D("  // Carr.Sec"))
        print(D(f"{root}  ·  {s.count} file{'s' if s.count != 1 else ''} {'that would be published' if s.git else 'checked'}{'  ·  history checked' if a.history and s.git else ''}\n"))
    if not findings:
        if not a.staged:
            print(I(" LOOKS CLEAN ") + "  Nothing found." + ("" if a.history or not s.git else D("  Run with --history to check old commits too.")) + "\n")
        return
    n = {k: sum(f["level"] == k for f in findings) for k in ("high", "medium", "low")}
    print((I(" DON'T PUBLISH YET ") if high else B("Worth a look")) + f"  {n['high']} high, {n['medium']} medium, {n['low']} low\n")
    for f in findings:
        tag = I(" HIGH ") if f["level"] == "high" else B("[MEDIUM]") if f["level"] == "medium" else D("[LOW]")
        print(f"{tag} {B(f['title'])}  {D(f['where'])}")
        print(f"   {f['detail']}")
        print(f"   {B('Fix:')} {f['fix']}\n")
    if a.staged and high:
        print("Commit stopped. Fix the items above, or commit anyway with  git commit --no-verify\n")
    elif not a.history and s.git and not a.staged:
        print(D("Run with --history to also check old commits. Deleted secrets stay in git history.\n"))
    sys.exit(1 if high else 0)


if __name__ == "__main__":
    main()
