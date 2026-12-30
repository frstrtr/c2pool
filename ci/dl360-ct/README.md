# dl360-ct: ephemeral container build runners

Self-hosted GitHub Actions runners for the `c2pool-build` legs. They run as
ephemeral Docker containers on one large build host: each container takes one
job and is then removed.

| File | Role |
|---|---|
| `Dockerfile` | Runner image: Ubuntu 24.04, gcc 13, cmake, ninja, ccache, conan 2.31.2, the system libraries the Linux build legs expect, and the actions runner. No sudo inside. |
| `entrypoint.sh` | Reads the single-use JIT runner config from stdin and runs one job. |
| `dl360-ct.sh` | Build host side: `build`, `volumes`, `holder`, `run-slot N`, `test [SHA]`, `stop [N\|holder]`, `status`. |
| `dl360-ct-supervise.sh` | Supervising machine side, where `gh` is authenticated: one loop per slot mints a JIT config and runs one container over ssh. |

## Limits per container

- `--cpus 12 --memory 80g --memory-swap 80g --pids-limit 16384` (memory = 48 GB of work plus the RAM-backed `_work`).
- `_work` is a 32 GB tmpfs and `/tmp` an 8 GB tmpfs. `BUILD_J=12`, `HEAVY_TEST_J=10` (tests at once in the sanitizer legs).
- `--cap-drop ALL`, `no-new-privileges`, user uid 1001; no docker socket, no host path, no restart policy, `--rm`.
- The shared ccache is a 30 GB tmpfs volume (`dl360-ct-ccache`, `CCACHE_MAXSIZE=28G`). The conan cache is a disk volume (`dl360-ct-conan`, one `CONAN_HOME` per runner name).

The CPU, memory, pids, `_work` and ccache sizes are environment variables of `dl360-ct.sh` (`CPUS`, `HEAVY_TEST_J`, `MEM`, `PIDS`, `WORK_TMPFS`, `CCACHE_SIZE`); the 8 GB `/tmp` is fixed in the script, and `CCACHE_MAXSIZE` in the `Dockerfile`.

## Nothing starts on its own

No container has a restart policy, and the supervisor loops are transient
`systemd-run --user` units with `Restart=no`. After a reboot of either machine,
nothing runs until someone starts it by hand.

## Start (first time, or after a restart)

On the build host, with these files in `~/dl360-ct/` (the supervisor runs `~/dl360-ct/dl360-ct.sh` over ssh):

1. Check free memory first. Each slot needs 80 GB and the ccache 30 GB; start only as many slots as fit next to the host's other workloads.
2. Image: load the saved one (`zstd -dc <saved>.tar.zst | docker load`, after `sha256sum -c <saved>.tar.zst.sha256`), or rebuild with `./dl360-ct.sh build`.
3. `./dl360-ct.sh volumes`, then `./dl360-ct.sh holder`.
   - A docker tmpfs volume is unmounted, and so emptied, whenever no container holds it. The holder container keeps the ccache alive between jobs.
4. Optional check: `./dl360-ct.sh test <full commit sha>` builds `c2pool-bch` once. Run it twice: the second build should report all ccache hits.

On the supervising machine (where `gh` is logged in with admin rights on the repo):

5. `CT_HOST=<ssh alias of the build host> ./dl360-ct-supervise.sh start N`

## Stop

- `CT_HOST=<alias> ./dl360-ct-supervise.sh stop` stops the slot loops and then the running slot containers.
- The runners are single-use JIT registrations: each is removed after its job. A container stopped before it took a job can leave an offline registration; the slot loop deletes it before it re-uses that name. There is no label to remove.
- `./dl360-ct.sh stop holder` on the build host also drops the ccache.

## Rebuild the image

`./dl360-ct.sh build` downloads the pinned actions-runner release, checks its
sha256 and builds the image. GitHub refuses runner versions below its current
floor ("deprecated and cannot receive messages"). To move to a newer one, set
`RUNNER_VERSION` and `RUNNER_SHA256` (the release notes list the sha256).

To save an image for a later `docker load`:

    docker save c2pool-ci-runner:24.04 | zstd -T4 -19 -o <file>.tar.zst
    sha256sum <file>.tar.zst > <file>.tar.zst.sha256

## When a job fails because of the runner

Stop the loops first (`CT_HOST=<alias> ./dl360-ct-supervise.sh stop`), so the failure doesn't
spread to more pull requests. Add the missing tool to the `Dockerfile`,
rebuild, then re-run the failed jobs.
