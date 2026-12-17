import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(r"^(%s)\.(%s)\.(%s)\Z" % (_NUM, _NUM, _NUM))
_WREN_RE = re.compile(
    r"^(%s)\.(%s)\.(%s)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
    % (_NUM, _NUM, _NUM)
)
_HERON_RE = re.compile(
    r"^(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?\Z"
    % (_NUM, _NUM, _NUM, _NUM, _NUM)
)
_CRANE_RE = re.compile(r"^(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z" % _NUM)
_DIGIT_RUN_RE = re.compile(r"[0-9]+")

_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _wren_pre_key(text):
    if text is None:
        return (1,)
    ids = []
    for ident in text.split("."):
        if ident.isdigit():
            if len(ident) > 1 and ident[0] == "0":
                return None
            if len(ident) > 9:
                return None
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return (0, tuple(ids))


def _heron_key(m):
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    release = [int(x) for x in m.group(2).split(".")]
    release.extend([0] * (5 - len(release)))
    if m.group(3) is not None:
        kind = m.group(3)
        num = int(m.group(4))
    elif m.group(5) is not None:
        kind = m.group(5)
        num = int(m.group(6))
    else:
        kind = None
        num = 0
    return (epoch, tuple(release), _SUFFIX_RANK[kind], num)


def _crane_non_digit_key(text):
    tokens = []
    for ch in text:
        if ch == "~":
            tokens.append((0, ch))
        elif "A" <= ch <= "Z" or "a" <= ch <= "z":
            tokens.append((2, ch))
        elif ch == ".":
            tokens.append((3, ch))
        else:
            tokens.append((4, ch))
    tokens.append((1, ""))
    return tuple(tokens)


def _crane_part_key(text):
    pairs = []
    i = 0
    n = len(text)
    while i < n:
        j = i
        while j < n and not ("0" <= text[j] <= "9"):
            j += 1
        k = j
        while k < n and "0" <= text[k] <= "9":
            k += 1
        digit = int(text[j:k]) if k > j else 0
        pairs.append((_crane_non_digit_key(text[i:j]), digit))
        i = k
        if i == n:
            break
    pairs.append((_crane_non_digit_key(""), 0))
    return tuple(pairs)


def _crane_key(m):
    if m.group(1) is not None:
        epoch = int(m.group(1))
    else:
        epoch = 0
    upstream = m.group(2)
    revision = m.group(3) if m.group(3) is not None else "0"
    for run in _DIGIT_RUN_RE.findall(upstream):
        if len(run) > 9:
            return None
    for run in _DIGIT_RUN_RE.findall(revision):
        if len(run) > 9:
            return None
    return (epoch, _crane_part_key(upstream), _crane_part_key(revision))


@functools.lru_cache(maxsize=100000)
def try_version_key(ecosystem, text):
    if not isinstance(ecosystem, str) or ecosystem not in ECOSYSTEMS:
        return None
    if not isinstance(text, str) or len(text) == 0 or len(text) > 64:
        return None
    if ecosystem == "plain":
        m = _PLAIN_RE.match(text)
        if not m:
            return None
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if ecosystem == "wren":
        m = _WREN_RE.match(text)
        if not m:
            return None
        pre = _wren_pre_key(m.group(4))
        if pre is None:
            return None
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)
    if ecosystem == "heron":
        m = _HERON_RE.match(text)
        if not m:
            return None
        return _heron_key(m)
    m = _CRANE_RE.match(text)
    if not m:
        return None
    return _crane_key(m)


def version_key(ecosystem, text):
    key = try_version_key(ecosystem, text)
    if key is None:
        raise ValueError("invalid version")
    return key
