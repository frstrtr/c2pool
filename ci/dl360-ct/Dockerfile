# c2pool CI build runner image for dl360g10 (ephemeral, one job per container).
# dl360-ct.sh build downloads the actions-runner tarball into the build
# context and checks its sha256 before this runs.
FROM ubuntu:24.04

ARG RUNNER_VERSION=2.338.2
ARG CONAN_VERSION=2.31.2
ENV DEBIAN_FRONTEND=noninteractive

# Everything the self-hosted Linux build legs expect pre-provisioned
# (build.yml / coin-matrix.yml skip apt on self-hosted), plus the dashbls
# autotools deps and the fuser/unzip guards' tools, so no job needs sudo.
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
      ca-certificates curl git jq unzip zip xz-utils zstd file pkg-config gh nodejs npm \
      build-essential g++ gcc make cmake ninja-build ccache \
      python3 python3-venv python3-pip \
      libsecp256k1-dev libssl-dev libleveldb-dev \
      autoconf automake libtool libgmp-dev \
      psmisc util-linux procps \
 && rm -rf /var/lib/apt/lists/*

# Conan at /usr/local/bin, as on the other self-hosted runners.
RUN python3 -m venv /opt/conan \
 && /opt/conan/bin/pip install --no-cache-dir "conan==${CONAN_VERSION}" \
 && ln -s /opt/conan/bin/conan /usr/local/bin/conan

# Unprivileged runner user; no sudo in the image.
RUN useradd -m -u 1001 -s /bin/bash runner
WORKDIR /home/runner/actions-runner
COPY actions-runner-linux-x64-${RUNNER_VERSION}.tar.gz /tmp/runner.tgz
RUN tar -xzf /tmp/runner.tgz && rm /tmp/runner.tgz \
 && ./bin/installdependencies.sh \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p _work /home/runner/.cache/ccache /home/runner/.conan2-ci \
 && chown -R runner:runner /home/runner

COPY --chown=runner:runner entrypoint.sh /home/runner/entrypoint.sh
RUN chmod 0755 /home/runner/entrypoint.sh

USER runner
ENV CCACHE_DIR=/home/runner/.cache/ccache \
    CCACHE_MAXSIZE=28G \
    CCACHE_COMPRESS=1 \
    BUILD_J=12
ENTRYPOINT ["/home/runner/entrypoint.sh"]
