"""Read and write target.env (the shell file harness/web_harness/detect_target.py writes). Used by the adapters."""
import shlex


def read_env(path):
    env = {}
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k] = (shlex.split(v) or [""])[0]
    return env


def write_env(path, env, who):
    with open(path, "w") as f:
        f.write(f"# written by harness/web_harness/detect_target.py, then {who}\n")
        for k, v in env.items():
            f.write(f"{k}={shlex.quote(str(v))}\n")
