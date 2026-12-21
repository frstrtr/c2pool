# Miner programs: what they do when the pool says no, is silent or hangs up

Read from the public source at two fixed versions:

- XMRig **v6.27.0**, github.com/xmrig/xmrig, commit `be97bc8f864fdd94b1c336c8ee62136578f0b080`
- XMRig-Proxy **v6.27.0**, github.com/xmrig/xmrig-proxy, commit `e4537ea7b0b9278909e3218112363964c57d1de8`

Every reference is `file:line` under `src/` at that version. The files below are byte-identical in
both repositories at these tags, so the proxy's connection to its pool behaves as XMRig's does:
`base/net/stratum/Client.cpp`, `Client.h`, `BaseClient.cpp`, `BaseClient.h`, `Pools.cpp`, `Pools.h`,
`Job.cpp`, `strategies/FailoverStrategy.cpp`, `strategies/SinglePoolStrategy.cpp` and
`base/net/tools/LineReader.cpp`. The last column says only what the proxy does with the miners behind it
(default mode `nicehash`, `proxy/splitters/nicehash/NonceMapper.cpp`).

## Numbers used in the table

| What | Value | Where |
|---|---|---|
| `retries` (closes in a row before the next pool) | 5 | `base/net/stratum/Pools.h:91`, set at `Pools.cpp:240-245` |
| `retry-pause` | 5 s | `base/net/stratum/Pools.h:92`, set at `Pools.cpp:248-253` |
| Time to set up a TCP connection | 20 s | `base/net/stratum/Client.h:57`, used at `Client.cpp:961-962, 319-321` |
| Time to wait for an answer | 20 s, then set back to 0 by `startTimeout()` in the same call | `Client.h:58`; `Client.cpp:571-572, 977-979` |
| Timer tick (all waits are checked once a second) | 1 s | `net/Network.h:74`; `Network.cpp:302-310` |
| `keepalive` interval (on when the pool entry sets it or the pool lists the extension, `Client.h:149`) | 60 s, or the pool entry's own value | `base/net/stratum/Pool.h:80`; `Client.cpp:982` |
| TCP keepalive of the socket | 60 s | `Client.cpp:590-592` |
| Log goes quiet | after `retries` failures in a row | `base/net/stratum/BaseClient.h:79`; reset on login `Client.cpp:857` |
| One pool entry / two or more | single-pool / failover strategy | `base/net/stratum/Pools.cpp:85-98` |
| Entry number inside the program | position in the list, from 0 | `FailoverStrategy.cpp:58`; `SinglePoolStrategy.cpp:38` |

"Entry #1" below is the first pool in the list (number 0 inside the program), "entry #2" the second (number 1).

## The table

| Case | Mining | After what time | How often it tries again | Back to the first pool | What its owner sees | XMRig-Proxy: the miners behind it |
|---|---|---|---|---|---|---|
| 1. Login answered with an error | Does not start: no job (`Client.cpp:828-839`). Entry #2 closes the connection; entry #1, a single pool and entries #3 and later keep it open, unless the message starts with `Unauthenticated`, `your IP is banned`, `IP Address currently banned` or `Invalid job id` (`Client.cpp:835-836, 989-1011`) | Kept open: no timer found (`Client.cpp:571-572, 977-979`). Closed: `retry-pause` (`Client.cpp:965-966, 315-316`) | Kept open: «not found» (no new try). Closed: every `retry-pause`, no limit found (`Client.cpp:927-945`) | Entry #1 kept open: never leaves entry #1; the failover acts only when a connection closes (`FailoverStrategy.cpp:131-148`) | `error: "<message>", code: <n>` (`Client.cpp:831-833`) | Proxy logs the same; its miners get no job while it has none (`NonceMapper.cpp:293-300`) |
| 2. Share answered with an error | Goes on (`Client.cpp:828-839`). The four messages of case 1, or entry #2, close the connection; mining then pauses (`Network.cpp:218-221`, `core/Miner.cpp:507-513`) and resumes with the next job (`core/Miner.cpp:613-617`) | At once; new connection after `retry-pause` | As case 3 when closed | As case 8 | `rejected (<acc>/<rej>) diff <d> "<message>" (<ms> ms)` (`Network.cpp:231-233`); when closed also `no active pools, stop mining` (`Network.cpp:219`) | The pool's message is passed to the miner as the answer to its share (`NonceMapper.cpp:249-251`) |
| 3. Connection closed after login, before any job | Stops if it was mining (`SinglePoolStrategy.cpp:97-105`, `FailoverStrategy.cpp:137-140`, `Network.cpp:218-221`) | `retry-pause`, checked on the 1 s tick (`Client.cpp:660-675, 927-945, 965-966, 315-316`) | Every `retry-pause`, no limit found; the counter only grows until a login works (`Client.cpp:943, 857`) | See case 8 | `read error: "end of file"` per try (`Client.cpp:880-886`) until `retries` failures, then nothing (`BaseClient.h:79`). A login answer without a job: `login error code: 2` (`Client.cpp:372-376, 848-853`) | Proxy logs `no active pools, stop` (`NonceMapper.cpp:229-235`); miners stay connected and each share is answered `Bad gateway` (`NonceMapper.cpp:131-132`, `proxy/Error.cpp:31`) |
| 4. No new job for a long time | Goes on with the last job; no job timer found in `Client::tick` (`Client.cpp:301-322`) | «not found». If `keepalive` is set for the pool entry (`-k`) or the pool lists the `keepalive` extension, a `keepalived` request is sent once the miner has sent nothing for `keepalive` seconds (`Client.h:149`; `Client.cpp:793-795, 308-309, 977-985`); an unanswered `keepalived` closes nothing (`Client.cpp:571-572, 979`) | «not found» | No change | Only the periodic `speed` lines; no message for the missing job: «not found» | No new job is pushed (`NonceMapper.cpp:293-300`); a miner sending nothing for 10 min is closed (`proxy/Miner.h:110`, `proxy/Miner.cpp:243-245, 281-283`, `proxy/Miners.cpp:101-118`) |
| 5. A share that gets no answer | Goes on | «not found»: the 20 s answer time is set back to 0 in the same call (`Client.cpp:571-572, 979`); the share's record waits until the next login clears it (`Client.cpp:638`) | «not found» | No change | Nothing for that share: no `accepted` or `rejected` line (`Network.cpp:226-238` runs only on an answer, via `BaseClient.cpp:85-94`) | The miner's share gets no answer either (`NonceMapper.cpp:146-148, 239-255`) |
| 6. A job with the same id again | Same id with another blob or target: taken as a new job (`base/net/stratum/Job.cpp:47-50`; `Client.cpp:439-442`). The same job again: connection closed (`Client.cpp:449-453`); the job of the login answer sent again: closed with no warning line (`Client.cpp:629, 445-446, 808-815`) | At once; new connection after `retry-pause` | As case 3 | As case 8 | Other blob: `new job from …` (`Network.cpp:290-291`). Same job: `duplicate job received, reconnect` (`Client.cpp:450`) and `no active pools, stop mining`; login job again: only `no active pools, stop mining` | As case 3 while the proxy reconnects |
| 7. A message it does not know | Goes on. Unknown method: ignored (`Client.cpp:806-819`). Answer to an id it never sent: ignored (`Client.cpp:822-867`, `BaseClient.cpp:59-82`). Object with neither id nor method: ignored (`Client.cpp:747-749`). Error object on a notification: logged and ignored (`Client.cpp:751-758`). A line longer than one network buffer: dropped without a message (`base/net/tools/LineReader.cpp:59-61`). `client.reconnect` is known: moves to the host and port it names (`Client.cpp:707-741`) | — | — | — | Not JSON, under 22 bytes or not starting with `{`: `JSON decode failed` (`Client.cpp:682-697`); error object: `error: "<message>", code: <n>` | Same on the proxy's pool connection |
| 8. Several pools in the settings | Pauses on each close while no pool is active (`FailoverStrategy.cpp:137-140`, `Network.cpp:218-221`) | Leaves entry #1 after `retries` closes in a row; entries #2 and later after their first close (`FailoverStrategy.cpp:142-148`) | Entry #1 keeps trying every `retry-pause` in the background (`FailoverStrategy.cpp:123-128`); the last entry does not pass back to entry #1 (`FailoverStrategy.cpp:146`) | Yes: the moment a login on entry #1 works, it uses entry #1 and closes the others (`FailoverStrategy.cpp:166-183`) | `use pool <host>:<port>` at each change (`Network.cpp:140-141`) | Same failover, made from the same settings (`NonceMapper.cpp:50`) |

## What the stand-in pool showed

XMRig v6.27.0, built from the tag, against a Python stand-in pool on `127.0.0.1`, inside a network
namespace with only the loopback interface, `retry-pause` 5 s (case 8: 2 s), `retries` 5. Times are from the
pool's log.

| Case | Scenario | Seen |
|---|---|---|
| 1 | `login_error` (`Invalid address`) | connection kept 30 s, no new try, no mining |
| 1 | `login_error_unauth` (`Unauthenticated`) | closed at once, new connection every 5.0 s |
| 2 | `share_error` (`Low difficulty share`) | each share `rejected`, mining and connection kept |
| 2 | `share_error_invalid_job` (`Invalid job id`) | closed at once, mining stopped, back after about 5-6 s |
| 3 | `close_after_login` | new connection every 5.0 s; log silent after the 5th |
| 4 | `no_new_job` (90 s), `no_new_job_keepalive`, `keepalive_no_ext` | mining kept; with `keepalive` at 10 s, `keepalived` came 10-11 s after the miner's last message; unanswered, nothing closed. `keepalive_no_ext` (set by the miner, extension not listed) shows nothing about it: the miner was never silent for more than 9.2 s; that case is read in the source only |
| 5 | `share_no_answer` (60 s) | shares sent with no answer, no close, no log line for them |
| 6 | `dup_job`, `login_job_repeat` | other blob: new job; same job: closed and back after `retry-pause`; login job again: closed, no warning line |
| 7 | `unknown` | `JSON decode failed` twice, one `error:` line, connection kept, next job taken |
| 8 | `failover_close`, `failover_login_error` | entry #2 after the 5th close; back to entry #1 when its login worked; with a login error entry #1 is kept and entry #2 is never tried |

The stand-in pool is not part of this repository. XMRig-Proxy was read, not run.
