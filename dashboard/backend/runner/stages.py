"""Which stages a run has. Same rule as the top of core's run.sh (tags -> stage list)."""
ORDER = "unpack arch detect bootcheck static interfaces mutator sequences llm gradient nonnet baseline dispatch multinode coverage nonnet_wait netsvc netsvc_wait triage rootcause summary result patchdiff".split()
STAGE_NAMES = set(ORDER)


def planned(tags: list[str]) -> list[str]:
    net, nn, baseline, multi, llm, pd, only = True, True, False, False, False, False, []
    for a in tags:
        if a == "network": nn = False
        elif a == "nonnet": net = False
        elif a == "baseline": baseline = True
        elif a == "llm": llm = True
        elif a in ("multinode", "bsp"): multi = True
        elif a == "patchdiff": pd = True
        elif a == "diffonly": pd = True; only += ["unpack", "arch", "detect", "bootcheck"]
        elif a in STAGE_NAMES: only.append(a)
    if only:
        want = set(only)
    else:
        want = {"unpack", "arch", "summary", "result"}
        if net:
            want |= {"detect", "bootcheck", "static", "interfaces", "mutator", "gradient", "coverage", "triage", "rootcause",
                     "netsvc", "netsvc_wait"}   # netsvc*: MIPS network daemons; run.sh skips them on ARM
            if baseline:
                want.add("baseline")
            else:
                want.add("sequences")
                if llm: want.add("llm")
                want.add("multinode" if multi else "dispatch")
        if nn:
            want |= {"nonnet", "nonnet_wait"}
    if pd:
        want.add("patchdiff")
    return [s for s in ORDER if s in want]
