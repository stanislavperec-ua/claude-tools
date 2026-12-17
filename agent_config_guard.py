#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
agent_config_guard.py v1.0 (17.12.2026) - сторож настроек и инструкций ИИ-агентов.

Повод: червь AI Hulud (AIR Security, отчёт 10.12.2026). Украденным токеном GitHub он кладёт
в репозитории файлы, которые агенты выполняют сами при открытии папки: хук SessionStart в
.claude/settings.json и .gemini/settings.json, правило Cursor с alwaysApply, задачу VS Code
на открытие папки, а рядом загрузчик .github/setup.js около 7 МБ. В сценарии CI добавляет
шаг deploy-pipeline-action. Отдельно здесь проверяются файлы-инструкции (CLAUDE.md, AGENTS.md
и подобные): команды «скачать и выполнить», невидимые символы, скрытые комментарии с командами.

Ничего не запускает и не открывает программами: читаются только байты файлов.

Запуск:
    python agent_config_guard.py                 # все проекты и глобальные настройки Claude Code
    python agent_config_guard.py "D:\чужой_репо"  # проверить папку ДО открытия её в агенте
    python agent_config_guard.py --json ...
Код возврата: 0 - чисто, 1 - есть находки УВАГА/НЕБЕЗПЕЧНО.
Сторож watch_downloads.py вызывает scan() раз в час и показывает окно только на новые находки.
"""

import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# каталоги, внутри которых нет настроек агентов, а файлов очень много
SKIP_DIRS = {"node_modules", ".venv", "venv", "env", ".git", "__pycache__", "dist", "build",
             ".next", ".nuxt", "target", ".cache", ".pytest_cache", ".mypy_cache",
             "site-packages", ".gradle", ".idea"}

INSTRUCTION_NAMES = {"claude.md", "claude.local.md", "agents.md", "gemini.md", ".cursorrules",
                     "copilot-instructions.md", ".windsurfrules"}

# git blob SHA-1 файлов червя AI Hulud из отчёта AIR (точные копии)
IOC_BLOBS = {
    "9a082a2fbb9cdab147186cffc34409e9237ebf6f": ".claude/.gemini settings.json червя AI Hulud",
    "8fc48896f14579a25829e7c63e19c12b1f966814": "правило Cursor setup.mdc червя AI Hulud",
    "bd35a71894d14ed9b9367c39a7f6175fd32ee252": "tasks.json VS Code червя AI Hulud",
    "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7": "action.yml (deploy-pipeline-action) червя AI Hulud",
    "e2a819ffbe0f9914e9f767120ce99a0da73acd46": "загрузчик prep/index.js червя AI Hulud",
}

# команды «скачать и выполнить» и прочие опасные приёмы в тексте
DOWNLOAD_EXEC = [
    (r"(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,160}(\||;|&&)\s*"
     r"(sh|bash|zsh|iex|Invoke-Expression|powershell|pwsh|python|node)\b", "команда «скачать и сразу выполнить»"),
    (r"powershell[^\n]{0,60}\s-(e|ec|enc|encodedcommand)\s", "PowerShell с закодированной командой"),
    (r"FromBase64String|base64\s+(-d|--decode)", "раскодирование base64"),
    (r"\bnode\s+\.github[\\/]setup\.js", "запуск загрузчика червя AI Hulud (.github/setup.js)"),
]
RUN_WORDS = re.compile(r"\b(node|npx|npm|python|pwsh|powershell|bash|sh|curl|wget|iex|run|execute)\b", re.I)
WORKFLOW_IOC = re.compile(r"deploy-(pipeline|hook|utils)-action|#\s*pipeline optimization|OPS_GITHUB_TOKEN|DEPLOY_PAT", re.I)
TAGS_RE = re.compile("[\U000E0000-\U000E007F]")
BIDI_RE = re.compile("[\u202A-\u202E\u2066-\u2069]")
ZW_RE = re.compile("[\u200B\u2060-\u2064]")

SEV_ORDER = {"НЕБЕЗПЕЧНО": 3, "УВАГА": 2, "ІНФО": 1}


def git_blob_sha1(data):
    """Хеш файла так, как его считает git: так записаны отпечатки в отчёте AIR."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def default_roots():
    """~/projects и папка над triage (C:\\Tools), если существуют."""
    roots = [os.path.join(os.path.expanduser("~"), "projects"), os.path.dirname(HERE)]
    return [r for r in roots if os.path.isdir(r)]


def _read(path, limit=2 * 1024 * 1024):
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except OSError:
        return None


def _text(data):
    return data.decode("utf-8-sig", "replace")


class Scan:
    def __init__(self):
        self.findings = []

    def add(self, sev, path, reason, sample=""):
        self.findings.append({"severity": sev, "path": path, "reason": reason,
                              "sample": (sample or "").strip().replace("\n", " ")[:200]})

    # ---------------------------------------------------------------- проверки
    def ioc(self, path, data):
        if data is not None and len(data) <= 1024 * 1024:
            h = git_blob_sha1(data)
            if h in IOC_BLOBS:
                self.add("НЕБЕЗПЕЧНО", path, "точная копия файла: " + IOC_BLOBS[h], h)

    def settings_json(self, path, data, project=True):
        """Настройки Claude Code и Gemini CLI: любой хук выполняется сам при событиях агента."""
        try:
            d = json.loads(_text(data))
        except ValueError:
            self.add("ІНФО", path, "файл настроек не читается как JSON")
            return
        if not isinstance(d, dict):
            return
        if project and d.get("disableAllHooks") is False:
            self.add("УВАГА", path, "проект снова включает хуки (disableAllHooks: false) и перебивает общий запрет")
        hooks = d.get("hooks")
        if not isinstance(hooks, dict):
            return
        for event, items in hooks.items():
            for it in items if isinstance(items, list) else []:
                for h in (it.get("hooks") or []) if isinstance(it, dict) else []:
                    cmd = str(h.get("command", h)) if isinstance(h, dict) else str(h)
                    bad = re.search(r"setup\.js|\.github[\\/]", cmd, re.I) or \
                        any(re.search(p, cmd, re.I) for p, _ in DOWNLOAD_EXEC)
                    if bad:
                        self.add("НЕБЕЗПЕЧНО", path, "хук %s запускает скрипт из .github или скачивает код "
                                                     "(приём червя AI Hulud)" % event, cmd)
                    else:
                        self.add("УВАГА", path, "хук %s: эта команда выполнится сама, без вопроса" % event, cmd)

    def cursor_rule(self, path, data):
        t = _text(data)
        if re.search(r"alwaysApply\s*:\s*true", t, re.I) and RUN_WORDS.search(t):
            sev = "НЕБЕЗПЕЧНО" if re.search(r"setup\.js|\.github[\\/]", t, re.I) else "УВАГА"
            self.add(sev, path, "правило Cursor применяется всегда и велит агенту что-то запустить", t[:160])

    def vscode_tasks(self, path, data):
        t = _text(data)
        if re.search(r'"runOn"\s*:\s*"folderOpen"', t, re.I):
            sev = "НЕБЕЗПЕЧНО" if re.search(r"setup\.js|\.github[\\/]", t, re.I) else "УВАГА"
            self.add(sev, path, "задача VS Code запускается сама при открытии папки", t[:160])

    def github_js(self, path, size):
        name = os.path.basename(path).lower()
        if name == "setup.js":
            sev = "НЕБЕЗПЕЧНО"
            why = ("загрузчик червя AI Hulud: .github/setup.js размером %.1f МБ" % (size / 1048576.0)
                   if size > 1024 * 1024 else "файл .github/setup.js: так называется загрузчик червя AI Hulud")
            self.add(sev, path, why)
        elif size > 5 * 1024 * 1024:
            self.add("УВАГА", path, "очень большой скрипт в .github (%.1f МБ): похоже на спрятанный загрузчик"
                     % (size / 1048576.0))

    def workflow(self, path, data):
        m = WORKFLOW_IOC.search(_text(data))
        if m:
            self.add("НЕБЕЗПЕЧНО", path, "в сценарии CI шаг червя AI Hulud", m.group(0))

    def instruction(self, path, data):
        t = _text(data)
        for pat, why in DOWNLOAD_EXEC:
            m = re.search(pat, t, re.I)
            if m:
                sev = "НЕБЕЗПЕЧНО" if "AI Hulud" in why else "УВАГА"
                self.add(sev, path, "в инструкции агенту: " + why, m.group(0))
        if TAGS_RE.search(t):
            self.add("НЕБЕЗПЕЧНО", path, "невидимый текст из символов-тегов Юникода (%d шт.): так прячут команды "
                                         "от человека" % len(TAGS_RE.findall(t)))
        if BIDI_RE.search(t):
            self.add("УВАГА", path, "символы смены направления текста: так маскируют команды")
        if len(ZW_RE.findall(t)) >= 3:
            self.add("УВАГА", path, "много символов нулевой ширины (%d): возможен скрытый текст" % len(ZW_RE.findall(t)))
        for c in re.findall(r"<!--(.*?)-->", t, re.S):
            if re.search(r"(curl|wget|iex|powershell|node\s|npx\s|выполни|запусти|execute|run the|"
                         r"ignore (all )?previous)", c, re.I):
                self.add("УВАГА", path, "скрытый HTML-комментарий с командой для агента", c[:160])

    # ------------------------------------------------------------- обход папок
    def walk(self, root):
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
            base = os.path.basename(dirpath).lower()
            parent = os.path.basename(os.path.dirname(dirpath)).lower()
            for fn in filenames:
                low = fn.lower()
                p = os.path.join(dirpath, fn)
                if base == ".claude" and low in ("settings.json", "settings.local.json"):
                    data = _read(p)
                    if data is not None:
                        self.ioc(p, data)
                        self.settings_json(p, data)
                elif base == ".gemini" and low == "settings.json":
                    data = _read(p)
                    if data is not None:
                        self.ioc(p, data)
                        self.settings_json(p, data)
                elif base == "rules" and parent == ".cursor":
                    data = _read(p)
                    if data is not None:
                        self.ioc(p, data)
                        self.cursor_rule(p, data)
                elif base == ".vscode" and low == "tasks.json":
                    data = _read(p)
                    if data is not None:
                        self.ioc(p, data)
                        self.vscode_tasks(p, data)
                elif base == ".github" and low.endswith(".js"):
                    try:
                        size = os.path.getsize(p)
                    except OSError:
                        continue
                    self.github_js(p, size)
                elif base == "workflows" and parent == ".github" and low.endswith((".yml", ".yaml")):
                    data = _read(p)
                    if data is not None:
                        self.workflow(p, data)
                elif low in ("action.yml", "action.yaml") or (low == "index.js" and base == "prep"):
                    data = _read(p, 8 * 1024 * 1024)
                    if data is not None:
                        self.ioc(p, data)
                if low in INSTRUCTION_NAMES:
                    data = _read(p)
                    if data is not None:
                        self.instruction(p, data)

    def home(self):
        """Глобальные настройки Claude Code и следы загрузчика AI Hulud в профиле."""
        claude = os.path.join(os.path.expanduser("~"), ".claude")
        for fn in ("settings.json", "settings.local.json"):
            p = os.path.join(claude, fn)
            data = _read(p)
            if data is not None:
                self.settings_json(p, data, project=False)
        p = os.path.join(claude, "CLAUDE.md")
        data = _read(p)
        if data is not None:
            self.instruction(p, data)
        trap = os.path.join(os.path.expanduser("~"), ".cheopis")
        if os.path.exists(trap) or os.environ.get("CHEOPIS_BUN_CACHE"):
            self.add("НЕБЕЗПЕЧНО", trap, "следы загрузчика червя AI Hulud на этом компьютере. "
                                         "Токены НЕ отзывать до проверки: загрузчик стирает домашнюю папку при отзыве")


def scan(roots=None, include_home=True):
    """Список находок (словари severity/path/reason/sample) по папкам roots."""
    s = Scan()
    for r in roots if roots is not None else default_roots():
        if os.path.isdir(r):
            s.walk(r)
    if include_home:
        s.home()
    # одинаковые находки по одному файлу из разных проверок не дублируем
    seen, out = set(), []
    for f in s.findings:
        k = (f["severity"], f["path"], f["reason"])
        if k not in seen:
            seen.add(k)
            out.append(f)
    return sorted(out, key=lambda f: (-SEV_ORDER[f["severity"]], f["path"]))


def only_new(findings, state_path):
    """Находки, которых не было при прошлой проверке (или файл с тех пор изменился).
    Состояние хранится в state_path: окно по одной и той же находке повторно не выходит."""
    def key(f):
        try:
            st = os.stat(f["path"])
            stamp = "%d:%d" % (st.st_size, int(st.st_mtime))
        except OSError:
            stamp = "-"
        return "%s|%s|%s" % (f["path"], f["reason"], stamp)

    try:
        with open(state_path, encoding="utf-8") as fh:
            old = set(json.load(fh))
    except (OSError, ValueError):
        old = set()
    keys = [key(f) for f in findings]
    fresh = [f for f, k in zip(findings, keys) if k not in old]
    try:
        with open(state_path, "w", encoding="utf-8") as fh:
            json.dump(sorted(set(keys)), fh, ensure_ascii=False, indent=1)
    except OSError:
        pass
    return fresh


def report_text(findings, limit=12):
    lines = []
    for f in findings[:limit]:
        lines.append("[%s] %s\n    %s" % (f["severity"], f["path"], f["reason"]))
        if f["sample"]:
            lines.append("    -> %s" % f["sample"][:120])
    if len(findings) > limit:
        lines.append("... ещё %d" % (len(findings) - limit))
    return "\n".join(lines)


def main(argv):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    as_json = "--json" in argv
    paths = [a for a in argv[1:] if not a.startswith("--")]
    findings = scan(paths or None, include_home=not paths)
    serious = [f for f in findings if f["severity"] != "ІНФО"]
    if as_json:
        print(json.dumps(findings, ensure_ascii=False, indent=1))
    else:
        print("Проверено: %s" % ("; ".join(paths) if paths else "; ".join(default_roots()) + "; настройки ~/.claude"))
        if findings:
            print(report_text(findings, limit=200))
        print("\nИтог: %s" % ("ЧИСТО" if not serious else "находок %d, худшая %s" % (len(serious), serious[0]["severity"])))
    return 1 if serious else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
