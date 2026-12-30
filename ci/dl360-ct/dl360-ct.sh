#!/bin/bash
# dl360-ct.sh — c2pool CI build runners as ephemeral containers on the build host.
# Runs as the build host's docker-group user. Touches no host package, no
# other container and no host path: only its image, its containers and its
# two named volumes.
#
#   dl360-ct.sh build                 build the image from this directory
#   dl360-ct.sh volumes               create the shared ccache tmpfs + conan disk volumes
#   dl360-ct.sh holder                keep the ccache tmpfs mounted between jobs (a docker
#                                     tmpfs volume is unmounted, i.e. emptied, whenever no
#                                     container holds it); no restart policy, so a reboot
#                                     leaves it stopped like everything else
#   dl360-ct.sh run-slot N            run ONE ephemeral runner container for slot N;
#                                     the single-use JIT config is read from stdin
#   dl360-ct.sh test [REF]            one manual c2pool-bch build in a slot-sized
#                                     container (no registration); prints timings
#   dl360-ct.sh stop [N|holder]       stop slot N, the ccache holder, or all slot containers
#   dl360-ct.sh status                containers, caps, volume usage
set -euo pipefail

IMAGE="${IMAGE:-c2pool-ci-runner:24.04}"
CPUS="${CPUS:-12}"
HEAVY_TEST_J="${HEAVY_TEST_J:-10}"  # tests at once in the sanitizer legs (build.yml: 8 when unset)
MEM="${MEM:-80g}"                 # 48 GB working + 32 GB _work tmpfs (charged to the cgroup)
WORK_TMPFS="${WORK_TMPFS:-32g}"
PIDS="${PIDS:-16384}"
CCACHE_VOL="${CCACHE_VOL:-dl360-ct-ccache}"     # tmpfs volume, shared by all slots
CCACHE_SIZE="${CCACHE_SIZE:-30g}"
CONAN_VOL="${CONAN_VOL:-dl360-ct-conan}"        # disk volume, per-runner subdirs (CONAN_HOME=$HOME/.conan2-ci/$RUNNER_NAME)
RUNNER_HOME=/home/runner
HERE="$(cd "$(dirname "$0")" && pwd)"

common_args() {  # $1 = container name
  echo --name "$1" --hostname "$1" \
       --cpus "$CPUS" --memory "$MEM" --memory-swap "$MEM" --pids-limit "$PIDS" \
       --cap-drop ALL --security-opt no-new-privileges \
       --tmpfs "$RUNNER_HOME/actions-runner/_work:rw,exec,nosuid,nodev,size=$WORK_TMPFS,uid=1001,gid=1001,mode=0755" \
       --tmpfs "/tmp:rw,exec,nosuid,nodev,size=8g,mode=1777" \
       -v "$CCACHE_VOL:$RUNNER_HOME/.cache/ccache" \
       -v "$CONAN_VOL:$RUNNER_HOME/.conan2-ci" \
       -e BUILD_J="$CPUS" -e HEAVY_TEST_J="$HEAVY_TEST_J"
}

case "${1:-}" in
  build)
    # Runner releases older than GitHub's floor are refused ("deprecated and
    # cannot receive messages"): pin a current one and verify its sha256.
    RV="${RUNNER_VERSION:-2.338.2}"; RSHA="${RUNNER_SHA256:-baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40}"
    tgz="$HERE/actions-runner-linux-x64-$RV.tar.gz"
    [ -f "$tgz" ] || curl -fsSL -o "$tgz" "https://github.com/actions/runner/releases/download/v$RV/actions-runner-linux-x64-$RV.tar.gz"
    echo "$RSHA  $tgz" | sha256sum -c - || { rm -f "$tgz"; exit 1; }
    nice -n 10 docker build --build-arg RUNNER_VERSION="$RV" -t "$IMAGE" "$HERE"
    ;;
  volumes)
    docker volume inspect "$CCACHE_VOL" >/dev/null 2>&1 || \
      docker volume create --driver local --opt type=tmpfs --opt device=tmpfs \
        --opt "o=size=$CCACHE_SIZE,uid=1001,gid=1001,mode=0770" "$CCACHE_VOL" >/dev/null
    docker volume inspect "$CONAN_VOL" >/dev/null 2>&1 || docker volume create "$CONAN_VOL" >/dev/null
    # The disk volume is created root-owned; hand it to uid 1001 once.
    docker run --rm --user 0 --cap-drop ALL --cap-add CHOWN -v "$CONAN_VOL:/v" "$IMAGE" chown 1001:1001 /v 2>/dev/null \
      || docker run --rm --user 0 --entrypoint chown -v "$CONAN_VOL:/v" "$IMAGE" 1001:1001 /v
    docker volume ls --filter name=dl360-ct
    ;;
  holder)
    docker ps -q --filter name=^dl360-ct-ccache-holder$ | grep -q . || \
      docker run -d --rm --name dl360-ct-ccache-holder --cpus 0.1 --memory 64m --pids-limit 16 \
        --cap-drop ALL --security-opt no-new-privileges --network none --user 1001:1001 \
        -v "$CCACHE_VOL:/ccache" --entrypoint /bin/sleep "$IMAGE" infinity >/dev/null
    docker ps --filter name=dl360-ct-ccache-holder --format "{{.Names}} {{.Status}}"
    ;;
  run-slot)
    n="${2:?slot number}"; name="dl360-ct-$n"
    # JIT config arrives on stdin and goes straight to the container's stdin;
    # it never appears in argv, env, or this script's output.
    exec docker run --rm -i $(common_args "$name") "$IMAGE"
    ;;
  test)
    ref="${2:-master}"; name="dl360-ct-test"
    docker run --rm $(common_args "$name") --entrypoint /bin/bash "$IMAGE" -c '
      set -euo pipefail
      export CONAN_HOME=$HOME/.conan2-ci/dl360-ct-test
      cd $HOME/actions-runner/_work
      t0=$(date +%s)
      git init -q c2pool && cd c2pool
      git fetch -q --depth 1 https://github.com/frstrtr/c2pool.git "'"$ref"'" && git checkout -q FETCH_HEAD
      echo "commit $(git rev-parse --short=9 HEAD)"
      conan profile detect --force >/dev/null
      bash ci/conan/lan-remote.sh
      t1=$(date +%s)
      conan install . --build=missing --output-folder=build_bch --settings=build_type=Release >/tmp/conan.log 2>&1 || { tail -40 /tmp/conan.log; exit 1; }
      t2=$(date +%s)
      cmake -S . -B build_bch -DCMAKE_TOOLCHAIN_FILE=build_bch/conan_toolchain.cmake \
        -DCMAKE_C_COMPILER_LAUNCHER=ccache -DCMAKE_CXX_COMPILER_LAUNCHER=ccache \
        -DCMAKE_BUILD_TYPE=Release -DCOIN_BCH=ON >/tmp/cmake.log 2>&1 || { tail -40 /tmp/cmake.log; exit 1; }
      t3=$(date +%s)
      ccache -z >/dev/null
      cmake --build build_bch --target c2pool-bch -j"$BUILD_J" >/tmp/build.log 2>&1 || { tail -60 /tmp/build.log; exit 1; }
      t4=$(date +%s)
      ls -la build_bch/src/c2pool/c2pool-bch | awk "{print \"binary\", \$5, \"bytes\"}"
      ./build_bch/src/c2pool/c2pool-bch --version 2>&1 | tail -1
      echo "nproc=$(nproc) BUILD_J=$BUILD_J"
      echo "secs: clone+setup=$((t1-t0)) conan=$((t2-t1)) cmake=$((t3-t2)) build=$((t4-t3)) total=$((t4-t0))"
      ccache -s | grep -E "Hits|Misses|Cache size" || true
      df -h $HOME/actions-runner/_work | tail -1
    '
    ;;
  stop)
    # Slots only; the ccache holder stays unless "stop holder" (stopping it empties the cache).
    if [ "${2:-}" = holder ]; then docker stop dl360-ct-ccache-holder; \
    elif [ -n "${2:-}" ]; then docker stop "dl360-ct-$2"; \
    else docker ps --filter name=dl360-ct- --format "{{.Names}}" | grep -v ccache-holder | xargs -r docker stop; fi
    ;;
  status)
    docker ps --filter name=dl360-ct- --format "table {{.Names}}\t{{.Status}}\t{{.RunningFor}}"
    docker stats --no-stream --filter name=dl360-ct- 2>/dev/null || true
    docker volume ls --filter name=dl360-ct
    ;;
  *) sed -n '2,15p' "$0"; exit 64 ;;
esac
