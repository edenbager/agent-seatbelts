#!/usr/bin/env python3
"""PreToolUse hook for Bash: deny dangerous commands that deny rules miss.

Permission rules match the command as written, so `bash -c 'rm -rf x'` or
`/bin/rm -rf x` can slip past them. These regexes look for the same commands
wherever a command can begin. This is a seatbelt, not a sandbox: a determined
script (variables, base64, a Python file) can still get around it.

Input:  the tool call as JSON on stdin.
Output: a "deny" decision as JSON on stdout, or nothing for "no opinion".
"""
import json
import re
import sys

# Places a new command can begin: start of text, after a separator, inside
# $(...), or inside `bash -c` / `eval`. Requiring one of these is what stops
# `git commit -m "remove rm -rf"` from being blocked.
START = r"""(?:^|[;&|\n(`{!]|\$\(|\s-(?:exec(?:dir)?|ok(?:dir)?)\s|\b(?:ba|z|da|k)?sh\s+(?:[-+]{1,2}\w[\w-]*\s+(?:[^-+\s;&|][^\s;&|]*\s+)?)*-\w*c\s+|\beval\s+)"""

# Things allowed between that start and the real command: quotes, a backslash
# (\rm), FOO=bar assignments, wrappers (sudo, xargs, ...), then a path (/bin/).
# Keep every piece able to match in one way only, and inside one line (a new line is its own START):
# when `a  b  c` can be split in many ways, a page of ordinary text takes minutes.
PATH = r"""(?:[^\s;&|'"]*/)?"""
SPACE = r"""[^\S\n]"""
GLUE = r"""(?:[^\S\n]|['"\\])*"""
WORD = r"""(?:"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|\\.|[^\s"'\\])+"""
WRAPPER = (
    r"""(?:\w+=(?:""" + WORD + r""")?['"]?|\d*[<>]{1,3}&?[^\s;&|(<>]+|""" + PATH +  # FOO="a b", or a redirect like 2>/dev/null
    r"""(?:sudo|doas|exec|command|builtin|env|nohup|time|nice|ionice|chrt|caffeinate|unbuffer|timeout|stdbuf"""
    r"""|xargs|do|then|else)"""
    r"""(?:""" + SPACE + r"""+(?:-\S+(?:""" + SPACE + r"""+[^-\s;&|\d]\S*)?|\d[^\s;&|<>]*))*)"""  # its flags and numbers: -u bob, 60
)
CMD = START + GLUE + r"""(?:""" + WRAPPER + SPACE + GLUE + r""")*""" + PATH

# git and its own options, such as -C "my dir", up to the subcommand.
GIT = CMD + r"""git(?:""" + SPACE + r"""+-""" + WORD + r"""(?:""" + SPACE + r"""+(?!-)""" + WORD + r""")?)*""" + SPACE + r"""+['"]?"""

# Everything up to the end of this one command. Used to find flags in any order.
SAME_CMD = r"""[^;&|\n]*"""

# .env, .envrc or .env.something, but not .env.example or .env.sample, which hold no real secrets.
ENV_FILE = r"""\.env(?:rc)?(?!\.(?:example|sample)(?![\w.*-]))(?:\.[\w.*-]+|\*)?"""

# A path that is an env file or inside a secrets/ directory.
SENSITIVE = (
    r"""(?<=[\s'"=@/(<:])"""
    r"""(?:""" + ENV_FILE + r"""(?=$|[\s'")/;|&<>,\]])|secrets(?=$|[/\s'");|&<>,\]]))"""
)

# `cp .env.example .env` names .env only as the destination, so nothing secret
# is read. It must end right after the destination: `cp .env.example .env /tmp/`
# copies the real .env out, so that form stays blocked, and so does any -t/--target-directory.
COPY_FROM_EXAMPLE = re.compile(
    r"""\bcp(?:\s+-(?![a-zA-Z]*t)[a-zA-Z]+)*\s+['"]?[^\s;&|'"]*\.env\.(?:example|sample)['"]?"""
    r"""\s+['"]?[^\s;&|'"]*\.env(?:\.[\w.-]+)?['"]?(?=\s*(?:$|[;&|\n)'"]))"""
)

READERS = (
    r"""(?:cat|tac|nl|less|more|head|tail|bat|grep|egrep|fgrep|rg|ag|awk|gawk|sed"""
    r"""|cut|sort|strings|xxd|od|hexdump|base64|diff|cp|mv|scp|rsync|tar|zip|curl|wget"""
    r"""|vi|vim|nano|open|source|jq|dd|\.)"""
)
INTERPRETERS = r"""(?:python\d*(?:\.\d+)?|node|ruby|perl|php)"""
SHELL = r"""(?:ba|z|da|k)?sh"""

RULES = [
    (
        # rm with both a recursive and a force flag, in any order or spelling.
        CMD + r"""rm['"]?(?=""" + SAME_CMD + r"""\s['"]?(?:-[a-zA-Z]*[rR]|--recursive))"""
        r"""(?=""" + SAME_CMD + r"""\s['"]?(?:-[a-zA-Z]*f|--force))""",
        "Blocked recursive force delete (rm -rf in any form). If it is only text (a message, "
        "PR body, heredoc), write it with the Write tool and pass the file (-F, --body-file).",
    ),
    (
        # git push with -f, --force, --force-with-lease, or a +branch refspec.
        GIT + r"""push['"]?(?=""" + SAME_CMD +
        r"""\s['"]?(?:-[a-zA-Z]*f[a-zA-Z]*\b|--force|\+\S|--mirror\b))""",
        "Blocked force push. Run it yourself if you really mean it.",
    ),
    (
        # A command that reads files, pointed at a secret file.
        CMD + READERS + r"""['"]?\s""" + SAME_CMD + SENSITIVE,
        "Blocked reading a secret file (.env or secrets/).",
    ),
    (
        # An interpreter one-liner mentioning a secret file. Scans past `;`
        # because `python3 -c "import os; open('.env')"` has one inside it.
        CMD + INTERPRETERS + r"""\b[^\n]*""" + SENSITIVE,
        "Blocked a script reading a secret file (.env or secrets/).",
    ),
    (
        # Input redirect from a secret file. The lookbehind skips << heredocs.
        r"""(?<!<)<\s*['"]?""" + PATH + r"""(?:""" + ENV_FILE + r"""(?=$|[\s'")/;|&])|secrets/)""",
        "Blocked redirecting a secret file into a command.",
    ),
    (
        # A download run without a pipe: bash <(curl ...), sh -c "$(curl ...)", eval/source/. of a download
        r"""(?:\b""" + SHELL + r"""\b|\beval\b|\bsource\b|(?:^|(?<=[\s;&|]))\.(?=\s))""" + SAME_CMD + r"""(?:<\(|\$\()\s*(?:curl|wget)\b""",
        "Blocked running a download in a shell. Download and read it first.",
    ),
    (
        # git's own hooks run the secret scan and checks, so the agent may not skip them.
        # `-n` means the same as --no-verify only for commit; on push it's a dry run.
        GIT + r"""(?:(?:commit|push|merge)['"]?(?=""" + SAME_CMD +
        r"""\s['"]?--no-v(?:e(?:r(?:i(?:fy?)?)?)?)?\b))""",
        "Blocked skipping git hooks. Run it yourself if you really mean it.",
    ),
    (
        # The same skip, by pointing git at another hooks folder, or unsetting it (only `git-hooks` exactly is fine;
        # reading it with --get or --list is fine).
        CMD + r"""git\b""" + SAME_CMD + r"""\s(?:-c\s*['"]?(?i:core\.hookspath)=|--config-env[=\s]['"]?(?i:core\.hookspath)=|config(?!""" + SAME_CMD +
        r"""\s--(?:get|get-all|list)\b)\s+(?:\S+\s+)*['"]?(?i:core\.hookspath)['"]?"""
        r"""(?!\s+['"]?git-hooks['"]?(?=\s*(?:$|[;&|\n]))))""",
        "Blocked skipping git hooks. Run it yourself if you really mean it.",
    ),
    (
        # The same skip through git's environment config.
        r"""(?i)GIT_CONFIG_(?:KEY_\d+=['"]?core\.hookspath|PARAMETERS=[^\n]*hookspath)""",
        "Blocked skipping git hooks. Run it yourself if you really mean it.",
    ),
    (
        # Settings deny `git reset --hard` and `git clean -f`; this catches the wrapped forms (bash -c, sudo).
        GIT + r"""(?:reset['"]?(?=""" + SAME_CMD + r"""\s--hard\b)"""
        r"""|clean['"]?(?=""" + SAME_CMD + r"""\s(?:-[a-zA-Z]*f|--force\b)))""",
        "Blocked a git command that throws away work (reset --hard, clean -f). Run it yourself if you mean it.",
    ),
]
COMPILED = [(re.compile(pattern), reason) for pattern, reason in RULES]

# `git commit -n` skips hooks too, but -n is also a letter in ordinary message text (`-m "add -n flag"`), so
# this rule runs on a copy where the -m/--message text is blanked. Only this rule: a message can hold $(...).
COMMIT_N = re.compile(GIT + r"""commit['"]?(?=""" + SAME_CMD + r"""\s-[a-zA-Z]*n)""")

# A pipe into a shell, or into an interpreter reading stdin: | sh, | sudo -E bash, | FOO=1 sh, | python3 -
PIPE_TO_SHELL = re.compile(
    r"""(?<!\|)\|(?!\|)\s*(?:(?:(?:sudo|env|nohup)(?:\s+-\S+(?:\s+[^-\s;&|]\S*)?)*|\w+=(?:""" + WORD + r""")?)\s+)*""" + PATH +
    r"""(?:""" + SHELL + r"""\b|""" + INTERPRETERS + r"""(?=(?:\s+-\S+)*\s*(?:-(?:\s|$)|$|[;&|\n])))""")
DOWNLOAD = re.compile(r"""\b(?:curl|wget)\b""")
# Ends the command before it. An & inside a web address or in 2>&1 doesn't.
SEPARATOR = re.compile(r""";|\|\||&(?![\w>%])""")
GROUPED = re.compile(r"""\([^(){}]*\)|\{[^(){}]*\}|"[^"]*"|'[^']*'""")  # (...), {...}, "..." or '...'


def pipes_download(command):
    """True when a download is piped into a shell: `curl x | sh`, or in brackets, `(curl x || exit 1) | sh`."""
    for pipe in PIPE_TO_SHELL.finditer(command):
        before = command[command.rfind("\n", 0, pipe.start()) + 1:pipe.start()]
        if before.count('"') % 2:  # a quote opened on an earlier line: look further back
            before = command[min(pipe.start() - len(before), max(0, pipe.start() - 2000)):pipe.start()]
        parts = [before]
        if before.count('"') % 2 and "$(" in before:  # "$(bash -c "curl x" | sh)": the pipe can be inside the last $(
            parts.append(before[before.rindex("$(") + 2:])
        for part in parts:
            found = True
            while found:  # shrink brackets and quotes to one word, innermost first, so a separator inside doesn't count
                part, found = GROUPED.subn(lambda m: " curl " if DOWNLOAD.search(m.group(0)) else " q ", part)
            if DOWNLOAD.search(SEPARATOR.split(part)[-1]):
                return True
    return False


# Bash joins quoted or escaped pieces of one word: r\\m, 'r'm and g"i"t run as rm and git. Unquote those pieces.
GLUED_QUOTES = re.compile(r"""(['"])([^\s'"]*)\1(?=[\w./-])|(?<=[\w./-])(['"])([^\s'"]*)\3""")
INNER_BACKSLASH = re.compile(r"""\\(?=[\w./-])""")
# A grep/rg search pattern is text, not a file: `rg ".env" src/` is a search, so its quoted pattern is blanked.
GREP_PATTERN = re.compile(r"""\b((?:e|f)?grep|rg|ag)((?:\s+-\S+)*)\s+(['"])[^'"\n]*\3""")
MESSAGE = re.compile(r"""(-[a-zA-Z]*m|--message)(=|\s+)(?:"(?:[^"\\]|\\.)*"|'[^']*')""")

# Quoted text with a space, newline or separator in it: blanked in a second copy, so that in
# `git commit -m "a; b" --no-verify` the ; doesn't look like the end of the command. A "$(cat <<EOF ... EOF)" message
# is taken as one piece, because it can hold quotes. A comment is kept, so its apostrophe doesn't open a quote.
QUOTED = re.compile(
    r"""(?P<keep>\\.|(?<!\S)\#[^\n]*)|"\$\(cat\s+<<-?\s*(?P<q>['"]?)(?P<end>\w+)(?P=q)\n.*?\n\s*(?P=end)\s*\)["]"""
    r"""|"(?:[^"\\]|\\.)*"|'[^']*'""", re.DOTALL)

EXCLUDE = re.compile(r"""(\s--exclude)(?:=|\s+)(['"]?)[\w.*-]+(/?)\2(?=$|[\s;&|)])""")
# tar counts an --exclude only before the first path, so only this part of it is read: its flags, `-f name` and excludes.
TAR_START = re.compile(r"""\btar(?:\s+[cvzjJpa]+f\s+[\w./][\w./-]*(?=\s))?(?:\s+(?:-[a-zA-Z]*f\s+[\w./][\w./-]*|-[a-zA-Z]+"""
                       r"""|--exclude(?:=|\s+)['"]?[\w.*-]+['"]?)(?=\s))+""")
# Harmless forms that name a secret file without reading it. Each is taken out, and the rest is still checked.
HARMLESS = [
    # `ls | grep .env`: with a pipe in front, the name is the search pattern. Only when nothing after it can take
    # the names it prints and read those files: no other pipe, and no closing bracket or backtick.
    (re.compile(r"""(\|\s*[ef]?grep(?:\s+-[civnowxEFq]+)*)\s+(?:\.env[\w.-]*|secrets)(?=\s*(?:$|(?:;|&&|\n)[^|)}`]*\Z))"""), r"\1 q"),
    # tar --exclude=.env, rsync --exclude .env: left out, not read.
    (TAR_START, lambda m: EXCLUDE.sub(r"\1=q", m.group(0) + " ")[:-1]),
    (re.compile(r"""\brsync\b[^;&|\n]*"""), lambda m: EXCLUDE.sub(r"\1=q", m.group(0))),
    # pytest runs a folder of tests called tests/secrets.
    (re.compile(r"""(\bpython\d*\s+-m\s+pytest\s(?:[^;&|\n$`<>()'"]{0,300}\s)?)tests/secrets(?:/\w+\.py|/)?(?=\s*(?:$|[\s;&|)]))"""), r"\1q"),
]
# python3 -c "import secrets; print(secrets.token_hex())": Python's own module for random keys, not the folder.
# But -c looks in the current folder first, so a project's own secrets.py would win. So it counts as harmless only
# when every word of the code is on this list: nothing here can open a file or name a project's own variable.
KEY_CODE = re.compile(r"""\b(python[\d.]*\s+-c\s+)(["'])([^"'\\$`]*)\2""")
KEY_WORDS = {"import", "from", "as", "print", "secrets", "string", "os", "sys", "for", "in", "range", "join", "str", "len", "hex",
             "token_bytes", "token_hex", "token_urlsafe", "choice", "randbelow", "randbits", "compare_digest", "SystemRandom", "random",
             "ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "punctuation", "hexdigits", "t", "i", "_"}


def key_code(match):
    words = re.findall(r"[^\W\d]\w*", match.group(3))
    return match.group(1) + "q" if KEY_WORDS.issuperset(words) else match.group(0)


# `git config core.hooksPath` with no value only prints it. Not after xargs, which adds a value.
READ_HOOKS_PATH = re.compile(r"""((?:^|[;&|\n(])""" + SPACE + r"""*)git\s+config\s+core\.hookspath(?=\s*(?:$|[;&|\n)]))""", re.IGNORECASE)


def blank(match):
    text = match.group(0)
    return text if match.group("keep") or not re.search(r"[\s;&|]", text) else "q"


def find_reason(command, cwd=""):
    """Return why this command should be denied, or None if it looks fine. Bash joins a line that ends with a
    backslash to the next one, but not in a comment, so the text is checked as written and joined.
    Each is checked again with quoted text blanked."""
    for text in dict.fromkeys((command, command.replace("\\\n", ""))):  # once when they are the same
        reason = find_in(text) or find_in(QUOTED.sub(blank, text))
        if reason:
            return reason
    return None


def find_in(command):
    # Before empty quotes go: `git config core.hooksPath ''` writes a value.
    command = READ_HOOKS_PATH.sub(r"\1q", command)
    # r''m and r""m run as rm, so remove empty quotes before matching.
    normalized = re.sub(r"""''|\"\"""", "", command)
    for _ in range(3):  # 'r''m' -> rm takes more than one pass
        normalized = GLUED_QUOTES.sub(lambda m: m.group(2) if m.group(1) else m.group(4), normalized)
    normalized = INNER_BACKSLASH.sub("", normalized)
    normalized = GREP_PATTERN.sub(r"\1\2 q", normalized)
    # Remove only the safe copy, so anything chained after it is still checked.
    normalized = COPY_FROM_EXAMPLE.sub("", normalized)
    for pattern, replacement in HARMLESS:
        normalized = pattern.sub(replacement, normalized)
    normalized = KEY_CODE.sub(key_code, normalized)
    for pattern, reason in COMPILED:
        if pattern.search(normalized):
            return reason
    if pipes_download(normalized):
        return "Blocked piping a download into a shell. Download and read it first."
    if COMMIT_N.search(MESSAGE.sub(r"\1\2q", normalized)):
        return "Blocked skipping git hooks. Run it yourself if you really mean it."
    return None


def main():
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return  # Not valid JSON: give no opinion, normal permissions still apply.
    if not isinstance(event, dict):
        return  # Not a tool call: same.

    command = (event.get("tool_input") or {}).get("command")
    reason = find_reason(command if isinstance(command, str) else "", event.get("cwd", ""))
    if reason:
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }))


if __name__ == "__main__":
    main()
