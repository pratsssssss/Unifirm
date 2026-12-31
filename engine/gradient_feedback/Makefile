# Gradient shim: patch-free overflow-gradient signal (prebuilt: libdispatch_grad.uclibc.so)
# ARM cross-build (needs ARM_PREFIX; see fetch_toolchain.sh):
arm:
	./build_arm.sh

toolchain:
	./fetch_toolchain.sh

clean:
	rm -f dispatch_grad.o libdispatch_grad.so libdispatch_grad.uclibc.so

.PHONY: arm toolchain clean
