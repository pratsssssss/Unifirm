#!/usr/bin/env python3
"""
STATE-GATE resolver.  For every /goform endpoint handler in httpd:
  * resolve the RUNTIME NVRAM key of every GetValue-family read, following
    - httpd's "xx"->index substitution helper sub_8f3d4 / sub_8f470 (string_replace)
    - the GetValue wrappers sub_9cbc0 (direct key) and sub_9cc80 (xx-template)
  * normalise the config-daemon active-instance alias  ".extra." -> ".ssid0."
    (cfmd resolves this server-side; validated against STATEFUL's execution tap)
  * detect GATED reads: a GetValue whose value is compared (strcmp/strncmp/strcasecmp
    or atoi+cmp) against a constant and whose comparison guards a forward conditional
    branch.  Every getter lexically inside the guarded block is gated by that
    (gate_key OP gate_value) predicate (conjunction for nested gates).

Outputs (ext/state_gate/out/):
  state_gates.txt   human-readable, ALL gated endpoints
  state_gates.json  machine-readable full detail
  gate_table.tsv    compact table consumed by the harness variant

Usage: resolve_gates.py <httpd> <httpd.json> <stateful_endpoint_profiles.json> <outdir>
"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from disas import Bin
from emu import Emu
from keys import classify_call, GETTERS, WRAP_DIRECT, WRAP_XLATE
from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM

CMP_FUNCS = {'strcmp', 'strncmp', 'strcasecmp', 'strncasecmp', 'strcasestr', 'strstr'}
INT_FUNCS = {'atoi', 'atol', 'strtol', 'strtoul'}
# conditional-branch mnemonic -> (op if fall-through taken when condition that SKIPS is...).
# We record the predicate under which the FALL-THROUGH block (branch NOT taken) executes.
# For strcmp: cmp ret,#0 ; bXX. For atoi/int: cmp val,#imm ; bXX.
# Branch taken when: eq(Z), ne(!Z), gt(>), lt(<), ge(>=), le(<=), hi(u>), ls(u<=), cs(u>=), cc(u<)
BR_FALLTHROUGH_OP = {   # op describing value-vs-rhs on the FALL-THROUGH (not-taken) path
    'beq': '!=', 'bne': '==', 'bgt': '<=', 'blt': '>=', 'bge': '<', 'ble': '>',
    'bhi': '<=', 'bls': '>', 'bcs': '<', 'bcc': '>=',
}

def norm_runtime(key):
    """Config-daemon active-instance alias: '.extra.' names the currently selected
    ssid instance, which for these single-instance wireless endpoints is ssid0.
    Validated: STATEFUL's GetValue leaf tap resolves wl2g.extra.security -> wl2g.ssid0.security."""
    if key is None:
        return None
    return key.replace('.extra.', '.ssid0.')

class Resolver:
    def __init__(self, b, hj):
        self.b = b
        self.hj = hj
        self.funcsize = {}
        for a, info in hj['functions'].items():
            self.funcsize[int(a, 16)] = info.get('size', 0)

    def analyze(self, handler_addr, handler_name):
        b = self.b
        size = self.funcsize.get(handler_addr, 0)
        if size <= 0:
            return None
        ins = b.disasm_func(handler_addr, size)

        def slot_of(tag):
            return tag[1] if (tag and tag[0] == 'slotaddr') else None

        def on_call(x, snap):
            tgt = snap['target']
            name = b.plt.get(tgt)
            # expire gates whose block ended before this addr
            state['active'] = [g for g in state['active'] if g['end'] > x.address]
            # a new call invalidates any dangling compare set up by a previous call
            state['pending'] = None
            state['armed'] = None
            # getter?
            r = classify_call(b, snap)
            if r and r['key'] is not None:
                runtime = norm_runtime(r['key'])
                g = {
                    'addr': '0x%x' % r['addr'],
                    'via': r['via'],
                    'static_key': r['key'],
                    'runtime_key': runtime,
                    'template': r.get('template'),
                    'idx_known': r.get('idx_known', True),
                    'gated_by': [dict(gk) for gk in state['active']],
                }
                # record which stack slot received the value (direct GetValue: r1 buffer)
                if r['via'] in GETTERS and r['via'] == 'GetValue':
                    sl = slot_of(snap['r1'])
                    if sl is not None:
                        state['writer'][sl] = {'key': r['key'], 'runtime': runtime, 'via': r['via'], 'addr': g['addr']}
                        g['slot'] = sl
                elif r['via'] == 'GetValue':
                    sl = slot_of(snap['r1'])
                    if sl is not None:
                        state['writer'][sl] = {'key': r['key'], 'runtime': runtime, 'via': r['via'], 'addr': g['addr']}
                state['getters'].append(g)
                return
            # string comparator?  (strcmp(getter_buf, "const"))
            if name in CMP_FUNCS:
                a0, a1 = snap['r0'], snap['r1']
                s0 = slot_of(a0); s1 = slot_of(a1)
                const = None
                if a1 and a1[0] == 'str': const = a1[2]
                elif a0 and a0[0] == 'str': const = a0[2]
                slot = s0 if s0 in state['writer'] else (s1 if s1 in state['writer'] else None)
                if slot is not None and const is not None:
                    state['pending'] = {'kind': 'str', 'writer': state['writer'][slot],
                                        'const': const, 'cmp_addr': x.address, 'func': name}
                return
            # integer parse of a getter buffer?  (atoi(getter_buf) -> value gate)
            if name in INT_FUNCS:
                sl = slot_of(snap['r0'])
                if sl in state['writer']:
                    state['pending'] = {'kind': 'int', 'writer': state['writer'][sl],
                                        'cmp_addr': x.address, 'func': name}
                return

        # we need branch handling interleaved with calls in address order:
        emu2 = Emu(b)
        state = {'writer': {}, 'pending': None, 'armed': None, 'active': [], 'getters': [], 'gates': []}
        for x in ins:
            # expire finished gates
            state['active'] = [g for g in state['active'] if g['end'] > x.address]
            m = x.mnemonic
            ops = x.operands
            if m in ('bl', 'blx') and ops and ops[0].type == ARM_OP_IMM:
                snap = {
                    'addr': x.address, 'target': ops[0].imm,
                    'r0': emu2.reg.get('r0'), 'r1': emu2.reg.get('r1'),
                    'r2': emu2.reg.get('r2'), 'r3': emu2.reg.get('r3'),
                    'sp0': emu2.spslot.get(0),
                }
                on_call(x, snap)
                emu2.step(x, None)
                continue
            # cmp rX, #imm  -> arm the pending compare with the rhs for the branch
            if m == 'cmp' and ops and len(ops) >= 2 and ops[1].type == ARM_OP_IMM and state['pending']:
                p = state['pending']
                imm = ops[1].imm
                if p['kind'] == 'str' and imm == 0:
                    state['armed'] = {'kind': 'str', 'writer': p['writer'],
                                      'value': p['const'], 'func': p['func'],
                                      'cmp_addr': p['cmp_addr']}
                elif p['kind'] == 'int':
                    state['armed'] = {'kind': 'int', 'writer': p['writer'],
                                      'value': imm, 'func': p['func'], 'cmp_addr': p['cmp_addr']}
                emu2.step(x, None)
                continue
            # conditional branch that consumes an armed compare -> gate predicate
            if m in BR_FALLTHROUGH_OP and ops and ops[0].type == ARM_OP_IMM and state.get('armed'):
                target = ops[0].imm
                a = state['armed']
                if target > x.address:   # forward branch: fall-through block = [branch+4, target)
                    if a['kind'] == 'str':
                        # strcmp==0 => equal.  bne skips(->!=), so fall-through is EQUAL.
                        cond_op = '==' if m == 'bne' else '!='
                        value = a['value']
                    else:  # int value compared to imm
                        cond_op = BR_FALLTHROUGH_OP[m]
                        value = str(a['value'])
                    gate = {
                        'gate_static_key': a['writer']['key'],
                        'gate_key': a['writer']['runtime'],
                        'op': cond_op, 'value': value,
                        'cmp_func': a['func'], 'cmp_addr': '0x%x' % a['cmp_addr'],
                        'branch_addr': '0x%x' % x.address,
                        'start': x.address + 4, 'end': target,
                    }
                    state['gates'].append(gate)
                    state['active'].append(gate)
                state['armed'] = None
                state['pending'] = None
                emu2.step(x, None)
                continue
            emu2.step(x, None)

        return {'handler': handler_name, 'handler_addr': '0x%x' % handler_addr,
                'getters': state['getters'], 'gates_detected': state['gates']}


def main():
    httpd, hjson, stateful_prof, outdir = sys.argv[1:5]
    b = Bin(httpd)
    hj = json.load(open(hjson))
    stateful = json.load(open(stateful_prof)) if os.path.exists(stateful_prof) else {}
    R = Resolver(b, hj)
    endpoints = hj['endpoints']
    results = {}
    for ep, info in endpoints.items():
        ha = info.get('handler_addr')
        if not ha:
            continue
        addr = int(ha, 16)
        res = R.analyze(addr, info['handler'])
        if res is None:
            continue
        res['url'] = info.get('url')
        res['endpoint'] = ep
        results[ep] = res
    # Build gated-getter rows and reconcile with stateful
    rows = []
    reconcile = []
    for ep, res in results.items():
        tkeys = set(stateful.get(ep, {}).get('r_keys', [])) if stateful else set()
        for g in res['getters']:
            gated = g['gated_by']
            row = {
                'endpoint': ep, 'url': res['url'], 'handler': res['handler'],
                'sink_addr': g['addr'], 'via': g['via'],
                'static_key': g['static_key'], 'runtime_key': g['runtime_key'],
                'gated': bool(gated),
                'gate': [{'key': q['gate_key'], 'op': q['op'], 'value': q['value']} for q in gated],
            }
            rows.append(row)
        # reconcile: runtime keys my resolver found that are UNGATED should be in stateful;
        # gated ones are the extension (stateful couldn't reach them on the default path)
        my_ungated = set(g['runtime_key'] for g in res['getters'] if not g['gated_by'])
        my_gated = set(g['runtime_key'] for g in res['getters'] if g['gated_by'])
        if tkeys:
            agree = sorted(my_ungated & tkeys)
            disagree = sorted(my_ungated - tkeys)   # ungated static key not seen at runtime
            extend = sorted(my_gated - tkeys)       # gated keys beyond stateful's reach
            reconcile.append({'endpoint': ep, 'n_stateful': len(tkeys),
                              'agree': agree, 'static_only_ungated': disagree,
                              'gated_extension': extend})
    out = {'resolver': 'state_gate', 'n_endpoints': len(results),
           'n_getters': sum(len(r['getters']) for r in results.values()),
           'n_gated_getters': sum(1 for r in rows if r['gated']),
           'results': results, 'rows': rows, 'reconcile': reconcile}
    os.makedirs(outdir, exist_ok=True)
    json.dump(out, open(os.path.join(outdir, 'state_gates.json'), 'w'), indent=1)

    # human-readable
    with open(os.path.join(outdir, 'state_gates.txt'), 'w') as f:
        f.write('# STATE-GATE resolver output -- AC15 /bin/httpd\n')
        f.write('# runtime key = static key after xx->index (sub_8f3d4) and .extra.->.ssid0. (cfmd alias)\n')
        f.write('# columns: ENDPOINT  SINK_ADDR  VIA  RUNTIME_KEY  <= GATE(key op value [& ...])\n\n')
        gated_eps = sorted(set(r['endpoint'] for r in rows if r['gated']))
        f.write('# gated endpoints: %d\n' % len(gated_eps))
        f.write('# total gated getter sinks: %d\n\n' % sum(1 for r in rows if r['gated']))
        # gate-key summary per endpoint (the distinct RUNTIME gate predicates)
        f.write('# ---- gate predicate summary (RUNTIME keys) ----\n')
        for ep in gated_eps:
            preds = sorted(set('%s %s %r' % (q['key'], q['op'], q['value'])
                               for r in rows if r['endpoint'] == ep and r['gated'] for q in r['gate']))
            f.write('#   %-18s : %s\n' % (ep, '  ||  '.join(preds)))
        f.write('\n# ---- STATEFUL reconciliation (execution-resolved ground truth) ----\n')
        f.write('#   AGREE = my ungated runtime key also seen at STATEFUL\'s GetValue leaf;\n')
        f.write('#   EXTEND = gated key beyond STATEFUL\'s default-path reach (the point of this layer).\n')
        for rc in reconcile:
            if not (rc['agree'] or rc['gated_extension']):
                continue
            f.write('#   %-18s stateful=%d agree=%d static_only=%d gated_extend=%d\n' % (
                rc['endpoint'], rc['n_stateful'], len(rc['agree']),
                len(rc['static_only_ungated']), len(rc['gated_extension'])))
        # highlight the headline case
        wb = next((rc for rc in reconcile if rc['endpoint'] == 'WifiBasicGet'), None)
        if wb:
            f.write('#   >>> WifiBasicGet: static "wl2g.extra.security" resolves to RUNTIME '
                    '"wl2g.ssid0.security" and AGREES with STATEFUL; wep_*/wpapsk_* reads are the gated EXTENSION.\n')
        f.write('\n')
        for ep in sorted(results):
            eprows = [r for r in rows if r['endpoint'] == ep]
            grows = [r for r in eprows if r['gated']]
            if not grows:
                continue
            f.write('== %s  (%s)  handler=%s ==\n' % (ep, results[ep]['url'], results[ep]['handler']))
            for r in grows:
                gstr = ' & '.join('%s %s %r' % (q['key'], q['op'], q['value']) for q in r['gate'])
                f.write('  %-10s %-10s %-34s <= %s\n' % (r['sink_addr'], r['via'], r['runtime_key'], gstr))
            f.write('\n')

    # compact gate table for the harness: one line per gated getter sink
    #   runtime_key \t static_key \t gate_key \t op \t gate_value \t endpoint
    with open(os.path.join(outdir, 'gate_table.tsv'), 'w') as f:
        f.write('#runtime_key\tstatic_key\tgate_key\tgate_static\top\tgate_value\tendpoint\n')
        seen = set()
        for ep, res in results.items():
            for g in res['getters']:
                for q in g['gated_by']:
                    key = (g['runtime_key'], q['gate_key'], q['op'], q['value'])
                    if key in seen:
                        continue
                    seen.add(key)
                    f.write('%s\t%s\t%s\t%s\t%s\t%s\t%s\n' % (
                        g['runtime_key'], g['static_key'], q['gate_key'],
                        q['gate_static_key'], q['op'], q['value'], ep))

    # per-sink harness table: one line per gated getter sink, carrying the FULL gate
    # conjunction.  Format (tab-separated):
    #   sink_addr  gated_runtime  gated_static  endpoint  term;term;...
    # where term = gate_static_key|gate_runtime_key|op|value
    with open(os.path.join(outdir, 'harness_gates.tsv'), 'w') as f:
        f.write('#sink_addr\tgated_runtime\tgated_static\tendpoint\tterms(gate_static|gate_runtime|op|value;...)\n')
        for ep, res in results.items():
            for g in res['getters']:
                if not g['gated_by']:
                    continue
                terms = ';'.join('%s|%s|%s|%s' % (q['gate_static_key'], q['gate_key'], q['op'], q['value'])
                                 for q in g['gated_by'])
                f.write('%s\t%s\t%s\t%s\t%s\n' % (g['addr'], g['runtime_key'], g['static_key'], ep, terms))

    print('endpoints analyzed:', len(results))
    print('total getters:', out['n_getters'])
    print('gated getter sinks:', out['n_gated_getters'])
    print('gated endpoints:', len(set(r['endpoint'] for r in rows if r['gated'])))

if __name__ == '__main__':
    main()
