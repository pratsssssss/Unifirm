#!/usr/bin/env python3
"""Per-call runtime-key extraction built on emu.Emu.

Direct NVRAM getters (PLT):
  GetValue(name, buf)             -> key = r0
  GetCfmValue(name, buf)          -> key = r0
  GetUrlValue(name, buf)          -> key = r0
  GetIniFileValue(file,name,buf)  -> key = r1
Wrappers found in httpd:
  sub_9cbc0(out,field,KEY,idxbuf) -> direct GetValue(KEY)      ; key = r2 (literal)
  sub_9cc80(out,field,TMPL,IDX,*) -> GetValue( replace(TMPL,'xx',str(IDX)) ) ; template=r2 idx=r3
The 'xx'->index substitution is sub_8f3d4 -> sub_8f470 (string_replace).
"""

GETTERS = {
    'GetValue': ('direct', 0),
    'GetCfmValue': ('direct', 0),
    'GetUrlValue': ('direct', 0),
    'GetIniFileValue': ('direct', 1),
}
WRAP_DIRECT = 0x9cbc0       # key literal in r2
WRAP_XLATE = 0x9cc80        # template r2, index r3 ("xx" -> index)
XLATE_HELPER = 0x8f3d4


def _as_str(tag):
    if tag and tag[0] == 'str':
        return tag[2]
    return None


def _as_int(tag):
    if tag and tag[0] == 'const':
        return tag[1]
    return None


def xx_replace(template, idx):
    if template is None:
        return None
    if 'xx' in template:
        if idx is None:
            # unresolved index: canonical primary instance is 0 (matches runtime ssid0)
            return template.replace('xx', '0'), False
        return template.replace('xx', str(idx)), True
    return template, True


def classify_call(b, snap):
    """Return dict describing the resolved key for a getter/wrapper call, or None."""
    tgt = snap['target']
    if tgt is None:
        return None
    name = b.plt.get(tgt)
    # PLT direct getter
    if name in GETTERS:
        _, argidx = GETTERS[name]
        key = _as_str(snap['r%d' % argidx])
        return {'via': name, 'kind': 'direct', 'key': key, 'idx_known': True,
                'template': key, 'addr': snap['addr']}
    # wrappers
    if tgt == WRAP_DIRECT:
        key = _as_str(snap['r2'])
        return {'via': 'sub_9cbc0', 'kind': 'direct', 'key': key, 'idx_known': True,
                'template': key, 'addr': snap['addr']}
    if tgt == WRAP_XLATE:
        tmpl = _as_str(snap['r2'])
        idx = _as_int(snap['r3'])
        key, known = xx_replace(tmpl, idx)
        return {'via': 'sub_9cc80', 'kind': 'xlate', 'key': key, 'idx_known': known,
                'template': tmpl, 'idx': idx, 'addr': snap['addr']}
    return None
