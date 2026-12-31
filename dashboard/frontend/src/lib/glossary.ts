// Plain-language help shown on hover ("?" icons). Offline: everything is in the bundle.
// CWE: short line for the tooltip, long text for the enlarged view. Wording follows the MITRE CWE definitions.

export type Cwe = { name: string; short: string; long: string }

export const CWE: Record<string, Cwe> = {
  'CWE-78': {
    name: 'OS command injection',
    short: 'Input from the request ends up inside a shell command the router runs.',
    long: 'The server builds an operating-system command (for example with system(), popen() or GoAhead\'s doSystemCmd()) and puts part of the HTTP request into it without neutralising shell characters such as ; | ` $( ). An attacker who can send that request can run their own commands on the router, usually as root. In this pipeline the harness turns the injected command into a crash (the "command oracle"), so the finding is proven without running anything harmful; on a real router the command would execute.',
  },
  'CWE-121': {
    name: 'Stack-based buffer overflow',
    short: 'A too-long value is copied into a fixed-size buffer on the stack and overwrites what lies after it.',
    long: 'A function copies data (often with strcpy, sprintf, sscanf or a GetValue-style getter) into a local array on the stack without checking its length. The extra bytes overwrite neighbouring stack data, including the saved return address. The pipeline proves this with a shadow stack that sees the saved return address being overwritten, or with the program counter landing outside every module. Impact: denial of service at least, often control of execution.',
  },
  'CWE-122': {
    name: 'Heap-based buffer overflow',
    short: 'Data is written past the end of a block allocated with malloc().',
    long: 'A write goes beyond the end of a heap block. Neighbouring heap data or allocator metadata is overwritten, which can crash the program later or be turned into code execution. The pipeline proves it with a guard-page heap: every block ends at an inaccessible page, so the first byte written past the block faults at the exact instruction (or a canary after the block is found broken when it is freed).',
  },
  'CWE-125': {
    name: 'Out-of-bounds read',
    short: 'The program reads memory outside the buffer it should be reading.',
    long: 'A load instruction reads before the start or after the end of a buffer. This can crash the program (denial of service) or leak memory contents. The pipeline labels it from the faulting instruction (a load), or, for heap buffers, from the guard-page heap that faults on the first byte read past the block.',
  },
  'CWE-119': {
    name: 'Memory access outside a buffer (general)',
    short: 'A memory error whose exact kind (read or write, stack or heap) is not pinned down.',
    long: 'The parent class of the buffer errors. The pipeline uses it only when the crash shows memory was accessed outside a valid buffer but the evidence does not say more: for example a fault inside a library routine after earlier corruption, or a crash in a non-network binary without symbols. It is a deliberate "not more specific than the evidence" label.',
  },
  'CWE-476': {
    name: 'NULL pointer dereference',
    short: 'The program uses a pointer that is NULL (or close to it), so it crashes.',
    long: 'A pointer that is NULL, or a small offset from NULL, is read or written. On this router that stops the web server: a denial of service that needs no special data. The pipeline labels it when the fault address is below 0x1000. Many of these are reached through GoAhead pages that need no login, which makes them pre-auth denial-of-service bugs.',
  },
  'CWE-787': {
    name: 'Out-of-bounds write',
    short: 'The program writes outside the bounds of a buffer.',
    long: 'A store instruction writes before the start or after the end of a buffer. Depending on what is overwritten this crashes the program or can be used to take control of it. The pipeline uses it when the faulting instruction is a store and neither the stack check nor the heap guard pins the buffer down further.',
  },
  'CWE-416': {
    name: 'Use after free',
    short: 'Memory is used after it was released with free().',
    long: 'The program keeps a pointer to a heap block after freeing it and then reads or writes through it. The freed memory may already belong to something else, so this can corrupt data or be used for code execution. The pipeline proves it with the guard-page heap: freed blocks become inaccessible, so the first use faults.',
  },
  'CWE-415': {
    name: 'Double free',
    short: 'The same memory block is freed twice.',
    long: 'free() is called twice on the same pointer. This corrupts the allocator\'s bookkeeping and is a classic route to code execution. The pipeline\'s guard-page heap records every allocation and reports the second free of a block directly.',
  },
  'CWE-617': {
    name: 'Reachable assertion',
    short: 'Input can trigger an assert()/abort() and stop the program.',
    long: 'The program calls abort() (for example from a failed assert or a libc consistency check) on attacker-controlled input, which stops the service: a denial of service. Labelled from SIGABRT.',
  },
  'CWE-835': {
    name: 'Infinite loop',
    short: 'Some input makes the program loop forever.',
    long: 'A loop whose exit condition the input can make unreachable. The service hangs (denial of service). The pipeline labels it from a stable hang with a loop detected in the replay.',
  },
  'CWE-134': {
    name: 'Uncontrolled format string',
    short: 'Input is used as a printf-style format string.',
    long: 'Request data reaches printf/sprintf as the format argument, so %-sequences in the input are interpreted. This can read memory, crash the program or write memory with %n.',
  },
  'CWE-369': { name: 'Divide by zero', short: 'A division by zero (SIGFPE).', long: 'An integer division by zero crashes the program (SIGFPE): a denial of service.' },
  'CWE-674': { name: 'Uncontrolled recursion', short: 'Recursion too deep: the stack runs out.', long: 'Input drives a recursion deep enough to exhaust the stack (fault on the stack guard page): a denial of service.' },
}

export const cweHelp = (id: string) => CWE[id] ?? { name: id, short: 'Weakness class from the CWE list (cwe.mitre.org).', long: `${id}: see https://cwe.mitre.org/data/definitions/${id.replace('CWE-', '')}.html` }

// help for words and controls on the pages (hover only)
export const HELP: Record<string, string> = {
  time: 'How long each target is fuzzed, in seconds. The default for a real run is 1 hour; 5 minutes is a quick check.',
  scope: 'Which binaries of the firmware to fuzz. All = the web server and the non-network binaries (firmware package parser, USB NTFS checker) side by side. Web server = only the network-facing HTTP server. Non-network = only the other binaries.',
  engine: 'Ours = our engine (real routes and form fields, structure-aware mutator, gradient shim) in fork mode. Ours, persistent = the same engine in persistent mode: one process handles many inputs and its state is restored after each one (about 2-3x faster). Stock AFL++ = plain AFL++ in QEMU mode, the baseline. Multi-node = the deterministic multi-node engine. Ours + stock = both, side by side, with a comparison table.',
  mutator: 'Our structure-aware mutator: it builds requests from the grammar recovered from the firmware (routes, fields, dangerous sinks). Off: plain AFL++ mutation on the same seeds. Turning it off also turns the scheduler off.',
  sched: 'Composite scheduler inside the mutator: gives more fuzzing energy to seeds near a dangerous sink that no input has reached yet, and to seeds that found new coverage before. Off by default.',
  sequences: 'Multi-request seeds: a state machine of the web server (login, then a page, then a form) is recovered by replaying requests, and sequences of requests become seeds. Finds bugs that need several requests in a row. Costs about 2-5 min before the fuzz starts.',
  rootcauseRun: 'Root cause per finding: which function, which input byte reaches it, and the path from the route to the crash. Costs about 2 min after the fuzz.',
  llm: 'Add seeds written by a small local language model (runs offline, CPU only). Off by default; the tool works without it.',
  patchdiff: 'Compare with an earlier run of an OLDER firmware: each old finding is replayed on this image and marked fixed, still vulnerable or regression; changed functions and removed routes are listed. Diff only skips fuzzing.',
  cores: 'CPU cores the run may use. A run uses every core it gets; the non-network binaries take one core each.',
  firmware: 'The firmware image (.bin) to test. Uploads are stored under their SHA-256 hash.',
  reproduced: 'The minimal input was replayed against the firmware\'s own binary in a fresh process and crashed it again (twice).',
  access: 'open = crashes without logging in (pre-auth, tested by replaying without the session cookie and without the harness\'s own login). login = needs a valid session (post-auth). n/a = not a network bug (e.g. a USB file).',
  cvss: 'CVSS 3.1 base score (0-10) for findings the classifier scores with high confidence.',
  execs: 'Executions per second: how many test inputs the fuzzer runs each second (all instances together).',
  edges: 'Branch pairs (edges) of the program the fuzzer has seen, as AFL counts them (hashed, so not a percentage).',
  crashes: 'Saved crashing inputs before deduplication; the Findings tab shows the distinct bugs.',
  rootcause: 'Crashes grouped by their real cause (handler, sink call site, input source, CWE) instead of by crash address.',
}
