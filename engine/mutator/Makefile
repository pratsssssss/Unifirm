# Mutator: structure-aware generation + composite scheduler (run.sh stage mutator builds the same library)
GRAMMAR ?= ../static_analysis/out/grammar.json
SINKS   ?= ../static_analysis/out/sinks.json

all: dispatch_mutator.so

# AFL++ custom mutator shared library, with the composite scheduler compiled in
# (afl_custom_fuzz_count / queue_get / queue_new_entry).
dispatch_mutator.so: dispatch_mutator.c composite_sched.c composite_sched.h minjson.h
	gcc -O3 -shared -fPIC -Wall -Wextra -o $@ dispatch_mutator.c composite_sched.c -lm

seeds: enrich_seeds.py
	python3 -I enrich_seeds.py $(GRAMMAR) seeds

clean:
	rm -f dispatch_mutator.so

.PHONY: all seeds clean
