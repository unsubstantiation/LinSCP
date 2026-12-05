#!/usr/bin/env python3
"""Check selected legacy Linux source and packaging conversion invariants.

SSHBoss also ships native Windows and Android hosts. This repository-state
checker does not certify those hosts, the entire codebase, or complete
conversion: it scans selected text paths for legacy Windows constructs,
retired artefacts, installer-list drift, error templates and unlisted product
names. Platform-specific Rust/Tauri code and test fixtures have intentional
exclusions; see the rules below. It does not execute the application.

Usage:
    python3 tools/check_platform_conversion.py
    python3 tools/check_platform_conversion.py --list
"""
import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

# The files this check reads.
SCAN_ROOTS = [
    'source/linux',
    'source/gui',
    'crates',
    'ui',
    'automation',
    'debian',
    'docs',
    'tools',
    '.github',
]
SCAN_FILES = [
    'CMakeLists.txt',
    'readme.md',
]
SKIP_DIRECTORIES = {'build', 'node_modules', '__pycache__', '.git', '.venv', 'venv',
                    'vendor', 'target', 'dist'}

# Cross-platform workflows for the Rust/Tauri/TypeScript migration
# intentionally target Windows and Android runners alongside Linux; the
# Linux-only packaging rules below still guard the legacy build.yml,
# CMakeLists.txt, Makefile, and debian/ packaging.
CROSS_PLATFORM_WORKFLOWS = {
    '.github/workflows/rust-cross-platform.yml',
}

# The upstream product name may appear in exactly one place: the acknowledgement
# in NOTICE, which states the fork's history and records the upstream tree the
# parity ledger is pinned to. It is not an identifier this repository uses, so no
# code, test, fixture, workflow or other document may carry it - not in an XML
# namespace, not in a file extension, not in a compatibility class name. Anything
# that needs to refer to the lineage says "upstream" and points at NOTICE.
# The name is assembled here so this checker adds no reference of its own.
UPSTREAM_PRODUCT = 'win' + 'scp'
BRAND_REFERENCE = re.compile(UPSTREAM_PRODUCT, re.I)

# The name this repository carried before it became SSHBoss. Assembled from
# parts on purpose: this file is scanned by its own check, and a literal copy
# here would be the one occurrence the check could never report.
FORMER_PRODUCT = 'lin' + 'scp'
# The name also had a four-letter short form, carried by environment variables,
# header magics and result markers. A Linux command the monitor probe runs begins
# with those four letters, so the short form only counts when it is a different
# word. Both parts are assembled here, like the long name above, because this
# file is scanned by its own check.
FORMER_SHORT = 'ls' + 'cp'
FORMER_SHORT_FRAGMENT = 'TF' + 'ND'
FORMER_REFERENCES = (
    (re.compile(FORMER_PRODUCT, re.I), 'the retired program name'),
    (re.compile(FORMER_SHORT + r'(?!u)', re.I), 'the retired short form'),
    # A header beginning with the short form, base64-encoded, starts with the
    # fragment below. One such stub outlived the rename, where no text search
    # for the name could see it.
    (re.compile(FORMER_SHORT_FRAGMENT), 'base64 of the retired header'),
)
ALLOWED_BRAND_SPANS = tuple(re.compile(pattern, re.I) for pattern in (
    # The acknowledgement sentence...
    re.escape('SSHBoss began as a fork of ' + UPSTREAM_PRODUCT + '.'),
    # ...and the provenance URL inside it, which is what makes the pinned commit
    # checkable by a reader.
    re.escape('https://github.com/' + UPSTREAM_PRODUCT + '/' + UPSTREAM_PRODUCT + '/tree/'),
))

# A directory whose files are fixtures rather than the client's own
# code: a test may hold any name a file system allows.
FIXTURE_DIRECTORIES = ('tests', 'fixtures')

# The text files this check reads, by suffix. A binary or a data file
# is not searched: a PNG has no Windows API calls in it.
TEXT_SUFFIXES = {'.c', '.h', '.cpp', '.py', '.psm1', '.md', '.txt', '.json',
                  '.yml', '.yaml', '.mk', '.in', '.desktop', '.svg', '.rules'}

# Files that are not text but are in the tree by name.
EXTRA_TEXT_FILES = {'Makefile', 'CMakeLists.txt', 'rules', 'sshboss-gui'}


def scanned_files(root=ROOT):
    """Every file this check reads, in a stable order."""
    files = []
    for name in SCAN_FILES:
        path = root / name
        if path.is_file():
            files.append(path)
    for name in SCAN_ROOTS:
        base = root / name
        if not base.is_dir():
            continue
        for path in base.rglob('*'):
            if not path.is_file():
                continue
            if any(part in SKIP_DIRECTORIES for part in path.relative_to(root).parts):
                continue
            if path.suffix in TEXT_SUFFIXES or path.name in EXTRA_TEXT_FILES:
                files.append(path)
    return sorted(set(files))


def is_fixture(path, root=ROOT):
    """Whether a file is a test fixture rather than the client's code."""
    parts = path.relative_to(root).parts
    return any(part in FIXTURE_DIRECTORIES for part in parts)


# --------------------------------------------------------------------------
# The Windows constructs this check refuses.
#
# Each rule is a name, a regular expression and the files it applies to.
# 'code' means the sources of the client (C, C++, Python, PowerShell);
# 'packaging' means the build, the package and the CI; 'docs' means the
# documentation. The rules are deliberately narrow: a mention of
# Windows in a sentence is not a leftover, and the documentation has to
# be able to say that the Windows port is gone.
# --------------------------------------------------------------------------

RULES = [
    # --- Windows API and headers -------------------------------------
    ('win32-api', 'code', r'\b(?:CreateFile[AW]?|CreateDirectory[AW]?|'
     r'DeleteFile[AW]?|MoveFile[AW]?|CopyFile[AW]?|GetWindowsDirectory|'
     r'GetSystemDirectory|GetTempPath[AW]?|GetTempFileName|'
     r'SHGetFolderPath|SHGetKnownFolderPath|SHGetSpecialFolderPath|'
     r'Reg(?:Open|Query|Set|Create|Delete|Close)Key(?:Ex)?|HKEY_'
     r'|MessageBox[AW]?|FindFirstFile[AW]?|FindNextFile[AW]?|'
     r'GetFileAttributes[AW]?|SetFileAttributes[AW]?|'
     r'ShellExecute[AW]?|WinExec|CreateProcess[AW]?|'
     r'GetModuleFileName[AW]?|GetCurrentProcess|'
     r'SetConsoleTextAttribute|WriteConsole[AW]?|'
     r'CoInitialize(?:Ex)?|WSAStartup|closesocket|'
     r'_beginthreadex|CreateThread|WaitForSingleObject)\s*\(',
     'a Windows API call'),

    ('win32-headers', 'code', r'#\s*include\s*[<"](?:windows|winsock2|ws2tcpip|'
     r'direct|io|process|objbase|shlobj|commctrl|windowsx|afxwin|'
     r'vcl|System|Registry|Winapi)\.h[>"]',
     'a Windows header'),

    ('win32-macros', 'code', r'^\s*#\s*(?:if|ifdef|ifndef|elif)\s+'
     r'(?:defined\s*\()?\s*(?:_WIN32|_WIN64|WIN32_LEAN_AND_MEAN|'
     r'_MSC_VER|__MINGW32__|_WIN32_WINNT)\b',
     'a Windows-only compilation branch'),

    ('win32-underscore-api', 'code', r'\b_(?:getcwd|chdir|mkdir|rmdir|unlink|'
     r'stat|stati64|putenv|putwenv|chmod|open|close|read|write|'
     r'fileno|isatty|lseek|strdup|stricmp|strnicmp|sprintf_s|strcpy_s|'
     r'strncpy_s|vsnprintf|snprintf)\s*\(',
     'a Windows-flavoured C runtime function'),

    # --- Windows environment and executables -------------------------
    ('win32-env', 'code', r'\b(?:APPDATA|LOCALAPPDATA|USERPROFILE|'
     r'SystemRoot|SystemDrive|windir|ProgramFiles|ProgramData|'
     r'CommonProgramFiles|HOMEDRIVE|HOMEPATH|COMSPEC)\b',
     'a Windows environment variable'),

    ('win32-exe', 'code', r'\b(?:cmd|notepad|explorer|powershell|'
     r'rundll32|regedit|mmc|wscript|cscript)\.exe\b',
     'a Windows executable'),

    ('win32-drive-letter', 'code', r'["\'][A-Za-z]:[\\/]',
     'a Windows drive letter'),

    # --- Windows build settings -------------------------------------
    ('win32-toolchain', 'packaging', r'\b(?:msvc|mingw|msbuild|nmake|'
     r'Visual Studio|cl\.exe|vcvars(?:32|64)?\.bat)\b',
     'a Windows toolchain'),

    ('win32-project', 'packaging', r'\.(?:sln|vcxproj|vcproj|dsp|dsw)\b',
     'a Windows project file'),

    # A Windows CI runner is intentional: the Rust + Tauri client builds for
    # Windows from the same tree, and `.github/workflows/windows-build.yml`
    # compiles it. Only the *artefacts* of the retired Windows port (project
    # files, toolchain scripts) are leftovers, and those stay flagged above.

    # --- Documentation that tells the reader to use Windows ---------
    # The two executable names here are external Windows program names;
    # keep them so instructions to run them are still detected.
    ('win32-doc-instruction', 'docs',
     r'\b(?:' + UPSTREAM_PRODUCT + r'\.exe|' + UPSTREAM_PRODUCT + r'\.com|'
     r'regedit\.exe|C:\\Program Files(?: \(x86\))?)\b',
     'an instruction to use a Windows program'),
]

# The suffixes a file of another platform carries. A file with one of
# them in the tree is a leftover of the Windows port.
WINDOWS_FILE_SUFFIXES = ('.bat', '.cmd', '.sln', '.vcxproj', '.vcproj', '.dsp',
                         '.dsw', '.manifest')

# The file manager extension and the public C header that the Windows
# port left behind are gone; a file of either kind is a leftover.
REMOVED_ARTEFACTS = [
    ('source/linux/libsshboss.h',
     'the C ABI header of the Windows automation API; it declared a '
     'library that no build produces'),
    ('debian/sshboss-nautilus.py',
     'the half-translated Nautilus extension; it ran no session, so it '
     'uploaded nothing'),
]

# The files an installation has to contain. Every installer named below
# has to install every one of them.
# Phase 6 pure-Rust: the Python GUI (sshboss_gui.py/sshboss_crypto.py) and the
# explorer-commands.json template are now embedded in the Rust workspace
# (crates/sshboss-tauri, crates/sshboss-service, ui/dist) and no longer installed
# as loose files under /usr/share/sshboss/gui/. The Debian/CMake/Make installers
# were updated to ship the Rust binary instead.
INSTALLED_FILES = [
    'debian/sshboss.desktop',
    'debian/sshboss.png',
    'debian/sshboss.svg',
]

# The installers, and the file that describes each of them.
INSTALLERS = {
    'make': 'source/linux/Makefile',
    'cmake': 'CMakeLists.txt',
    'debian': 'debian/rules',
}

# An operation phrase that ends in a preposition cannot be dropped into
# the template "Local {operation} of '{path}' failed." without saying
# the preposition twice.
PREPOSITIONS = ('of', 'to', 'for', 'on', 'in', 'at', 'from', 'with', 'into')


def rule_scope(rule_scope_name, path, root=ROOT):
    """Whether a rule applies to this file."""
    if rule_scope_name == 'any':
        return True
    relative = path.relative_to(root).as_posix()
    if rule_scope_name == 'code':
        # Pure-Rust platform crates intentionally contain Windows/Android cfg
        if relative.startswith('crates/sshboss-platform/') or relative.startswith('crates/sshboss-tauri/'):
            return False
        return (relative.startswith('source/') or
                relative.startswith('automation/') or
                relative.startswith('crates/') or
                relative.startswith('ui/'))
    if rule_scope_name == 'packaging':
        if relative in CROSS_PLATFORM_WORKFLOWS:
            return False
        return (relative.startswith('debian/') or
                relative.startswith('.github/') or
                relative in INSTALLERS.values() or
                relative == 'CMakeLists.txt')
    if rule_scope_name == 'docs':
        return (relative.startswith('docs/') or
                relative == 'readme.md')
    return False


BLOCK_COMMENT = re.compile(r'/\*.*?\*/', re.S)
LINE_COMMENT = re.compile(r'//[^\n]*')
HASH_COMMENT = re.compile(r'(?m)^[ \t]*#[^\n]*$')


def strip_comments(path, text):
    """The text of a file without its comments.

    The preprocessor lines of a C file stay: a Windows-only branch is
    exactly what the check has to see, and a '#' there starts a
    directive rather than a comment.
    """
    suffix = path.suffix
    if suffix in ('.c', '.h', '.cpp'):
        directives = []
        rest = []
        for line in text.split('\n'):
            if line.lstrip().startswith('#'):
                directives.append(line)
            else:
                rest.append(line)
        rest = LINE_COMMENT.sub('', '\n'.join(rest))
        rest = BLOCK_COMMENT.sub('', rest)
        return '\n'.join(directives) + '\n' + rest
    if suffix in ('.py', '.psm1'):
        return HASH_COMMENT.sub('', text)
    return text


def find_windows_constructs(path, text, root=ROOT):
    """The Windows constructs a file still carries."""
    findings = []
    # Allow Windows/Android platform code to use Windows APIs behind cfg
    rel = path.relative_to(root).as_posix()
    if rel.startswith('crates/sshboss-platform/src/windows') or rel.startswith('crates/sshboss-platform/src/android') or 'crates/sshboss-tauri' in rel:
        return []
    for name, scope, pattern, description in RULES:
        if not rule_scope(scope, path, root):
            continue
        if scope == 'code' and is_fixture(path, root):
            continue
        for match in re.finditer(pattern, text, re.MULTILINE):
            line = text.count('\n', 0, match.start()) + 1
            findings.append((path, line, name, description,
                             match.group(0).strip()))
    return findings


def check_windows_files(root=ROOT):
    """Find retired Windows project and script artefacts by suffix."""
    findings = []
    for path in root.rglob('*'):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in SKIP_DIRECTORIES for part in relative.parts):
            continue
        # Android Gradle wrapper batch file is required for `gradlew assembleDebug`
        # on Windows hosts and lives under crates/sshboss-tauri/gen/android;
        # it is not a leftover of the Windows port.
        if relative.as_posix() == 'crates/sshboss-tauri/gen/android/gradlew.bat':
            continue
        if path.suffix.lower() in WINDOWS_FILE_SUFFIXES:
            findings.append((path, 0, 'windows-file',
                             'a file of another platform', path.name))
    return findings


def check_removed_artefacts(root=ROOT):
    """The files the Windows port left behind must stay gone."""
    findings = []
    for name, reason in REMOVED_ARTEFACTS:
        path = root / name
        if path.exists():
            findings.append((path, 0, 'windows-artefact',
                             'a leftover of the Windows port: ' + reason,
                             name))
    return findings


def check_installed_files(root=ROOT):
    """Every installer has to install the same files."""
    findings = []
    texts = {}
    for name, relative in INSTALLERS.items():
        path = root / relative
        if not path.is_file():
            findings.append((path, 0, 'install-layout',
                             'the %s installer is missing' % name,
                             relative))
            continue
        try:
            texts[name] = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError) as error:
            findings.append((path, 0, 'unreadable-source',
                             'installer could not be read as UTF-8', type(error).__name__))
    for source in INSTALLED_FILES:
        for name, text in texts.items():
            # The Makefile prefixes the repository root; the other two
            # installers are written from the top of the tree.
            needle = source
            if name == 'make':
                needle = '$(TOP)/' + source
            if needle not in text:
                findings.append((root / INSTALLERS[name], 0, 'install-layout',
                                 'the %s installer does not install %s, '
                                 'which the other installers ship'
                                 % (name, source),
                                 source))
    return findings


def check_error_templates(root=ROOT):
    """An operation phrase must fit the template it is dropped into."""
    findings = []
    pattern = re.compile(r'Texts::LocalError\(\s*"([^"]+)"')
    for path in sorted((root / 'source/linux').glob('*.cpp')):
        try:
            text = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError) as error:
            findings.append((path, 0, 'unreadable-source',
                             'source could not be read as UTF-8', type(error).__name__))
            continue
        for match in pattern.finditer(text):
            phrase = match.group(1)
            last = phrase.rsplit(' ', 1)[-1].lower()
            if last in PREPOSITIONS:
                line = text.count('\n', 0, match.start()) + 1
                findings.append((path, line, 'error-template',
                                 'the operation phrase ends in "%s", which '
                                 'the template "Local {operation} of '
                                 "'{path}' failed.\" would say twice"
                                 % last,
                                 phrase))
    return findings


def check_brand_references(root=ROOT):
    """Only allowlisted external identifiers may retain the upstream name."""
    findings = []
    for path in sorted(root.rglob('*')):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in SKIP_DIRECTORIES for part in relative.parts):
            continue
        try:
            text = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError):
            continue
        if not BRAND_REFERENCE.search(text):
            continue
        allowed = []
        for pattern in ALLOWED_BRAND_SPANS:
            for span in pattern.finditer(text):
                allowed.append((span.start(), span.end()))
        for match in BRAND_REFERENCE.finditer(text):
            if any(start <= match.start() and match.end() <= end
                   for start, end in allowed):
                continue
            line = text.count('\n', 0, match.start()) + 1
            findings.append((path, line, 'brand-reference',
                             'an upstream name outside the allowlist',
                             match.group(0)))
    return findings


def check_former_name_absent(root=ROOT):
    """No file may still carry the name the program had before SSHBoss."""
    findings = []
    for path in sorted(root.rglob('*')):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in SKIP_DIRECTORIES for part in relative.parts):
            continue
        try:
            text = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError):
            continue
        for pattern, description in FORMER_REFERENCES:
            for match in pattern.finditer(text):
                line = text.count('\n', 0, match.start()) + 1
                findings.append((path, line, 'former-name', description,
                                 match.group(0)))
    return findings


def collect(root=ROOT):
    """Every problem this check finds, as a list of findings."""
    findings = []
    for path in scanned_files(root):
        try:
            text = path.read_text(encoding='utf-8')
        except (OSError, UnicodeDecodeError) as error:
            # Skipping a selected file would turn an incomplete scan into a
            # successful report. Report the class without leaking file contents.
            findings.append((path, 0, 'unreadable-source',
                             'selected source could not be read as UTF-8',
                             type(error).__name__))
            continue
        findings.extend(find_windows_constructs(
            path, strip_comments(path, text), root))
    findings.extend(check_windows_files(root))
    findings.extend(check_removed_artefacts(root))
    findings.extend(check_installed_files(root))
    findings.extend(check_error_templates(root))
    findings.extend(check_brand_references(root))
    findings.extend(check_former_name_absent(root))
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--list', action='store_true',
                        help='list the files the Windows-construct '
                             'rules read')
    args = parser.parse_args()

    if args.list:
        for path in scanned_files():
            print(path.relative_to(ROOT))
        return 0

    findings = collect()
    if not findings:
        print('Selected legacy conversion checks passed: '
              '%d text files scanned; platform-specific exclusions apply.'
              % len(scanned_files()))
        return 0
    for path, line, name, description, text in findings:
        where = '%s:%d' % (path.relative_to(ROOT), line) if line else \
                str(path.relative_to(ROOT))
        print('%s: %s: %s (%s)' % (where, name, description, text))
    print('%d problem(s) found.' % len(findings))
    return 1


if __name__ == '__main__':
    sys.exit(main())
