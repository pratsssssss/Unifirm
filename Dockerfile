# Tool image of the submission: everything the run needs is in it, nothing is fetched at run time.
#
#   build (needs network, once):  docker build -t unifirm:1.0 .
#   or load the saved image:      docker load < unifirm-1.0.tar.gz
#
# Pinned (versions in the image built on 2026-12-06 are listed in README.md, "Versions"):
#   base image   ubuntu:24.04 by digest
#   packages     Ubuntu snapshot archive of one date (ARG SNAPSHOT)
#   AFL++        tag v4.32c, commit c340a022e2546488c15f85593d0f37e30eeaab3a (checked), qemu mode built for ARM (/afl);
#                the same commit built for MIPS32 little endian (/afl-mipsel) and big endian (/afl-mips), each with
#                its saptang-architecture.json manifest (harness/architecture/build-afl-qemu.sh; the arch stage checks it)
#   code         this folder (COPY . /work): sources, prebuilt ARM shims, vendored Python libraries (engine/static_analysis/_pylibs),
#                the local LLM (engine/llm_seeds/model + tools), the NTFS seed images
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ARG SNAPSHOT=20261201T000000Z
ENV DEBIAN_FRONTEND=noninteractive
# the snapshot archive is https: the CA bundle first (plain archive), everything else from the pinned snapshot
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN apt-get -o APT::Snapshot=${SNAPSHOT} update && apt-get -o APT::Snapshot=${SNAPSHOT} install -y --no-install-recommends \
    build-essential git ca-certificates python3 python3-pip python3-venv \
    qemu-user-static gcc-arm-linux-gnueabi binutils-arm-linux-gnueabi gcc-mipsel-linux-gnu \
    squashfs-tools file curl wget time procps \
    meson ninja-build libglib2.0-dev libpixman-1-dev pkg-config flex bison \
    automake autoconf libtool python3-setuptools cpio xz-utils gdb-multiarch binwalk \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 -b v4.32c https://github.com/AFLplusplus/AFLplusplus /afl \
 && test "$(git -C /afl rev-parse HEAD)" = c340a022e2546488c15f85593d0f37e30eeaab3a
WORKDIR /afl
RUN make NO_NYX=1 afl-fuzz afl-showmap afl-tmin afl-analyze afl-cmin
RUN cd qemu_mode && CPU_TARGET=arm NO_PYTHON=1 ./build_qemu_support.sh
# /afl4m: the same AFL++ with a 4 MiB test-case limit (NTFS images are 1.25-2 MiB), qemu runner copied byte for byte
RUN cp -a /afl /afl4m && cd /afl4m \
 && grep -q '^#define MAX_FILE (1 \* 1024 \* 1024L)$' include/config.h \
 && sed -i 's/^#define MAX_FILE (1 \* 1024 \* 1024L)$/#define MAX_FILE (4 * 1024 * 1024L)/' include/config.h \
 && rm -f afl-fuzz afl-showmap afl-tmin && make NO_NYX=1 afl-fuzz afl-showmap afl-tmin >/dev/null \
 && cp -p /afl/afl-qemu-trace /afl4m/afl-qemu-trace \
 && [ "$(sha256sum < /afl/afl-qemu-trace)" = "$(sha256sum < /afl4m/afl-qemu-trace)" ]
# MIPS32 runners for the arch stage (mips32le -> qemu target mipsel, mips32be -> mips): same AFL++ commit, own trees
COPY harness/architecture/build-afl-qemu.sh harness/architecture/profiles.json /opt/arch/harness/architecture/
RUN bash /opt/arch/harness/architecture/build-afl-qemu.sh mips32le /afl-mipsel \
 && bash /opt/arch/harness/architecture/build-afl-qemu.sh mips32be /afl-mips \
 && rm -rf /opt/arch
ENV PATH=/afl:$PATH
COPY . /work
# writable places for a run without root (the judge starts the container with its own user id): output, scratch, /run
RUN mkdir -p /out /mnt && chmod 1777 /out /mnt /run /tmp && chmod -R a+rX /work && rm -rf /work/Output && ln -s /out /work/Output
# real-coverage plugin (run.sh stage coverage): built here so a run needs no compiler step and no network
RUN mkdir -p /opt/cov && bash /work/engine/coverage/build.sh /opt/cov/cov.so && chmod a+r /opt/cov/cov.so
ENV IN_IMAGE=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
USER 1000:1000
WORKDIR /work
ENTRYPOINT ["/work/run.sh"]
