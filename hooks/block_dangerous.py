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
START = r"""(?:^|[;&|\n(`{!]|\$\(|\s-(?:exec(?:dir)?|ok(?:dir)?)\s|\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-\w*c\s+|\beval\s+)"""

# Things allowed between that start and the real command: quotes, a backslash
# (\rm), FOO=bar assignments, wrappers (sudo, xargs, ...), then a path (/bin/).
PATH = r"""(?:[^\s;&|'"]*/)?"""
WRAPPER = (
    r"""(?:\w+=\S*|""" + PATH +
    r"""(?:sudo|exec|command|builtin|env|nohup|time|nice|timeout|stdbuf|xargs|do|then|else)"""
    r"""(?:\s+(?:-\S+(?:\s+[^-\s;&|]\S*)?|\d+\w*))*)"""
)
CMD = START + r"""[\s'"\\]*(?:""" + WRAPPER + r"""\s+[\s'"\\]*)*""" + PATH

# Everything up to the end of this one command. Used to find flags in any order.
SAME_CMD = r"""[^;&|\n]*"""

# .env or .env.something, but not .env.example, which holds no real secrets.
ENV_FILE = r"""\.env(?!\.example(?![\w.*-]))(?:\.[\w.*-]+|\*)?"""

# A path that is an env file or inside a secrets/ directory.
SENSITIVE = (
    r"""(?<=[\s'"=@/(<:])"""
    r"""(?:""" + ENV_FILE + r"""(?=$|[\s'")/;|&<>,\]])|secrets/)"""
)

# `cp .env.example .env` names .env only as the destination, so nothing secret
# is read. It must end right after the destination: `cp .env.example .env /tmp/`
# copies the real .env out, so that form stays blocked.
COPY_FROM_EXAMPLE = re.compile(
    r"""\bcp(?:\s+-\S+)*\s+['"]?[^\s;&|'"]*\.env\.example['"]?"""
    r"""\s+['"]?[^\s;&|'"]*\.env(?:\.[\w.-]+)?['"]?(?=\s*(?:$|[;&|\n)'"]))"""
)

READERS = (
    r"""(?:cat|tac|nl|less|more|head|tail|bat|grep|egrep|fgrep|rg|ag|awk|gawk|sed"""
    r"""|cut|sort|strings|xxd|od|hexdump|base64|diff|cp|mv|scp|rsync|tar|zip|curl|wget"""
    r"""|vi|vim|nano|open|source|\.)"""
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
        CMD + r"""git(?:\s+-\S+(?:\s+\S+)?)*\s+['"]?push['"]?(?=""" + SAME_CMD +
        r"""\s['"]?(?:-[a-zA-Z]*f\b|--force|\+\S|--mirror\b))""",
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
        r"""(?<!<)<\s*['"]?""" + PATH + ENV_FILE + r"""(?=$|[\s'")/;|&])""",
        "Blocked redirecting a secret file into a command.",
    ),
    (
        # Download piped into a shell: curl ... | sh
        r"""\b(?:curl|wget)\b[^;&\n]*\|\s*(?:sudo\s+)?""" + PATH + SHELL + r"""\b""",
        "Blocked piping a download into a shell. Download and read it first.",
    ),
    (
        # The same thing without a pipe: bash <(curl ...) or sh -c "$(curl ...)"
        r"""\b""" + SHELL + r"""\b""" + SAME_CMD + r"""(?:<\(|\$\()\s*(?:curl|wget)\b""",
        "Blocked running a download in a shell. Download and read it first.",
    ),
    (
        # git's own hooks run the secret scan and checks, so the agent may not skip them.
        # `-n` means the same as --no-verify only for commit; on push it's a dry run.
        CMD + r"""git(?:\s+-\S+(?:\s+\S+)?)*\s+['"]?(?:(?:commit|push|merge)['"]?(?=""" + SAME_CMD +
        r"""\s['"]?--no-v(?:e(?:r(?:i(?:fy?)?)?)?)?\b)|commit['"]?(?=""" + SAME_CMD + r"""\s-[a-zA-Z]*n))""",
        "Blocked skipping git hooks. Run it yourself if you really mean it.",
    ),
    (
        # The same skip, by pointing git at another hooks folder for one command.
        CMD + r"""git\b""" + SAME_CMD + r"""\s(?:-c\s+['"]?(?i:core\.hookspath)=|config\s+(?:\S+\s+)*['"]?(?i:core\.hookspath)['"]?\s+(?!['"]?git-hooks\b))""",
        "Blocked skipping git hooks. Run it yourself if you really mean it.",
    ),
]
COMPILED = [(re.compile(pattern), reason) for pattern, reason in RULES]

def find_reason(command, cwd=""):
    """Return why this command should be denied, or None if it looks fine."""
    # r''m and r""m run as rm, so remove empty quotes before matching.
    normalized = re.sub(r"""''|\"\"""", "", command)
    # Remove only the safe copy, so anything chained after it is still checked.
    normalized = COPY_FROM_EXAMPLE.sub("", normalized)
    for pattern, reason in COMPILED:
        if pattern.search(normalized):
            return reason
    return None


def main():
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return  # Not valid JSON: give no opinion, normal permissions still apply.

    reason = find_reason(event.get("tool_input", {}).get("command", ""), event.get("cwd", ""))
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
