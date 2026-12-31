#!/usr/bin/env python3
"""
llm_client.py - thin wrapper around a REAL local llama.cpp model (CPU).

Spawns the llama-cli binary we built under engine/llm_seeds/tools/llama.cpp with the
downloaded Qwen2.5-0.5B-Instruct GGUF, single-turn, no server dependency. Returns
the raw completion string. This is the only place the model is ever called, and it
is used ONLY by the off-loop enrichment daemon -- never by the mutator/engine.
"""
import os, subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
EXT  = os.path.dirname(HERE)
CLI_DEFAULT   = os.path.join(EXT, "tools", "llama.cpp", "build", "bin", "llama-cli")
MODEL_DEFAULT = os.path.join(EXT, "model", "qwen2.5-0.5b-instruct-q4_k_m.gguf")


class LLM:
    def __init__(self, model=None, cli=None, threads=8, ctx=4096, n_predict=320,
                 temp=0.4, top_p=0.9, seed=0):
        self.cli = cli or os.environ.get("LLM_CLI", CLI_DEFAULT)
        self.model = model or os.environ.get("LLM_MODEL", MODEL_DEFAULT)
        self.threads = threads
        self.ctx = ctx
        self.n_predict = n_predict
        self.temp = temp
        self.top_p = top_p
        self.seed = seed
        if not os.path.exists(self.cli):
            raise FileNotFoundError(f"llama-cli not found: {self.cli}")
        if not os.path.exists(self.model):
            raise FileNotFoundError(f"model not found: {self.model}")

    def name(self):
        return os.path.basename(self.model)

    def complete(self, user_prompt, system="You are a precise assistant that outputs only valid JSON.",
                 n_predict=None, timeout=240):
        cmd = [
            self.cli, "-m", self.model, "-st", "--no-display-prompt",
            "-t", str(self.threads), "-c", str(self.ctx),
            "-n", str(n_predict or self.n_predict),
            "--temp", str(self.temp), "--top-p", str(self.top_p),
            "-s", str(self.seed),
            "-sys", system, "-p", user_prompt,
        ]
        try:
            p = subprocess.run(cmd, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=timeout)
        except subprocess.TimeoutExpired:
            return ""
        out = p.stdout.decode("utf-8", "replace")
        # llama-cli (newer builds) prints a banner + the echoed prompt line ("> ...")
        # before the completion, and a "[ Prompt: .. t/s ]" footer after it. Drop the
        # footer/EOG tails first.
        for marker in ("[ Prompt:", "[end of text]", "<|im_end|>", "\nExiting..."):
            idx = out.find(marker)
            if idx != -1:
                out = out[:idx]
        # Strip the echoed prompt: the model's real completion starts right after the
        # tail of our prompt is echoed back. Locate the prompt's last line.
        tail = user_prompt.strip().splitlines()[-1][-40:]
        pos = out.rfind(tail)
        if pos != -1:
            out = out[pos + len(tail):]
        return out.strip()


if __name__ == "__main__":
    import sys
    llm = LLM()
    print("MODEL:", llm.name())
    print(llm.complete(sys.argv[1] if len(sys.argv) > 1 else
                       "Return a JSON object: {\"ok\": true}. JSON only."))
