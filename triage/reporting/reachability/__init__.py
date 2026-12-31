"""UNIFIRM reachability -- attacker reachability.

Automated attacker-reachability proof via inter-binary call-graph evidence.
For a confirmed finding, prove a pre-auth network request can reach the faulting
function with evidence that spans multiple ELFs, and emit the `reachability`
object consumed by dispatch_triage / csaf (CSAF report section 5).

Three independent evidence lines, all offline / stdlib:
  1. static inter-binary call graph   (callgraph.py)   -- the plumbing exists
  2. dynamic executed chain            (trace.py)       -- this input took it
  3. SaTC-style keyword bridge         (keyword_bridge) -- the socket hop is real

Real firmware data is bridged from static-analysis output by layer2_import.py
(no Ghidra needed). ghidra_export.py is an optional alternative front end that
runs inside Ghidra (Jython/py2) and is not imported here.
"""
from . import callgraph, trace, keyword_bridge, certificate, layer2_import, realbuild  # noqa: F401

__version__ = "2.0"

build_certificate = certificate.build_certificate
