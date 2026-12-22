# FACTORY.md — Express Factory

A three-seat factory in Band Desktop: one seat plans, one builds, one checks. Nothing in
the mandates names this track; the same three files are meant to drive any "build a
service to a written spec" job.

## Seats

| Seat (room name) | Mandate | Harness | Model | Effort | Owns |
|---|---|---|---|---|---|
| Express Lead | `mandates/express-lead.md` | Claude Code | `claude-opus-5-5` | medium | The plan: numbered work items, each with *Why*, *Done when* and *Out of scope*; order of work; the final "done" call. Writes no product code. |
| Express Author | `mandates/express-author.md` | Claude Code | `claude-opus-5-5` | medium | All code, tests, `Dockerfile` and `RUN.md`. Hands each item to the Checker with the commit and how to verify it. |
| Express Reviewer | `mandates/express-reviewer.md` | Claude Code | `claude-opus-5-5` | medium | Accept or reject each work item. Runs the item's decisive checks itself from a clean checkout, plus the clean, no-network container check; where another seat already ran a check on the same commit, it may cite that report instead of repeating it (the dispatch asks seats not to repeat verified work), and says so. Never fixes code. |

All three seats share one harness and model. We first planned a different model family
for the Checker (so it would not share the Builder's blind spots); the Codex runtime would
not start reliably inside Band Desktop on our machine, so we chose three Claude Code seats
over losing the run. The separation that matters is kept by the mandates instead: the
Checker runs the checks that decide a verdict itself, from a clean checkout.

## How work flows

1. A human pastes **one fixed dispatch per stage** into the room, addressed to the Lead
   (workspace paths, spec path, target folder, "do not open later stages", "build to the
   spec, not to the shipped checks"). The template is below; between stages only the
   stage number and the line about the starting folder change.
2. The Lead posts a plan (WI-1, WI-2, …), always starting with a run-setup item: how the
   service is built, started and tested in a clean container with no network.
3. The Lead hands one work item at a time to the Author. Every item carries *Done when* —
   the exact checks the Reviewer will run — and, where the job states a limit (time,
   memory, concurrency), a measured margin against that limit, not just "within it".
4. The Author builds, commits, and hands the commit hash and verification steps to the
   Reviewer.
5. The Reviewer answers **ACCEPTED: WI-n** or **REJECTED: WI-n** with, per finding: what it
   ran, what it expected, what it got, and the smallest reproduction. A rejection goes to
   the Author with the Lead copied; the Lead may re-scope or split the item.
6. When every item is accepted and the full test run passes in the clean container, the
   Lead posts a final report: what was built, what passes, what is known to be missing.

Rules that keep this honest (in the mandates, or in the dispatch where marked):
- Foundation before tuning: correctness, restarts, concurrent use and speed are accepted
  first; better results come as a separate, later item.
- A review runs for at most two cycles; an item rejected three times is re-planned smaller
  once, then marked not done and listed, rather than looping.
- A skipped, deleted or weakened test is a failure. Code that only works with network
  access is a failure. An item that breaks an earlier one is rejected.
- Nothing outside the repository and the dispatched workspace is read; later stages'
  specs, tests and simulators are not opened (dispatch).
- One check runs at a time (dispatch; parallel checks overloaded the machine and timed out).

## Setup (to stand it up again)

1. Band Desktop, three agents named as above, all with transport Claude Code CLI and model
   `claude-opus-5-5`; paste each mandate into its agent's instructions.
2. Run every seat from a **clean Claude Code configuration** (its own config directory),
   so the seats load no personal `CLAUDE.md`, memory, hooks, skills or account-synced
   tools. A global `CLAUDE.md` counts as part of a mandate; ours load none. The wrapper we
   select as each seat's Claude executable (`band provider executable select`):

   ```sh
   #!/bin/sh
   export CLAUDE_CONFIG_DIR="$HOME/.claude-df"   # empty config home, signed in once
   export ENABLE_CLAUDEAI_MCP_SERVERS=false
   export CLAUDE_CODE_DISABLE_AUTO_MEMORY=1
   export DISABLE_AUTOUPDATER=1
   for a in "$@"; do
     case "$a" in -p|--print) exec "$HOME/.local/bin/claude" --disable-slash-commands "$@" ;; esac
   done
   exec "$HOME/.local/bin/claude" "$@"
   ```

   Each seat's runtime: `band runtime template set --as <agent> --transport claude-code-cli
   --spawn-command claude --claude-permission-mode auto --runtime-model claude-opus-5-5`.
3. Permissions: all three seats run Claude Code in auto permission mode, so nobody is
   asked to approve anything during the run (its classifier still refused a few commands,
   which the seats worked around in the room).
4. A new room with the three agents, an empty result repository with its own git
   identity, Docker running, at least 10 GB of free disk. The seats install what they
   need for checks inside the workspace (Python with Playwright and Chromium for the
   dashboard, OR-Tools for the Reviewer's plan check, Go images for tests).
   Our machine: Apple M6, 12 cores, 16 GB RAM, macOS, Docker Desktop.
5. Restart the Band daemon and confirm each seat answers before dispatching: "Connected"
   did not always mean the model was signed in.
6. Paste stage 1's dispatch. Paste the next stage's only after the Lead's final report for
   the previous one.

## The submitted run

Room `Exposure run 2` (`room.json`), 17 Dec 2026 (UTC). Human messages in the room: the four
dispatches, nothing else.

| Stage | Dispatched (UTC) | Accepted after | Reviewer rejections |
|---|---|---|---|
| 1 | 07:24 | 38 min | 1 — WI-2: the RUN.md test command failed on most runs (a flaky concurrency test) |
| 2 | 08:17 | 75 min | 2 — WI-3: dashboard Refresh followed the wrong token; WI-4: a burst of concurrent plan requests went over the time limit |
| 3 | 11:33 | 3 h 25 min | 1 — WI-2: two findings from the Reviewer's own check of the plans with an independent constraint solver, and a burst of 50 plans over 800 ms |
| 4 | 16:33 | 2 h 56 min | 1 — WI-3: a burst of 50 plans went over its 800 ms margin |

Seats' messages run from 07:24 to 19:37 UTC (12 h 13 min). That includes two waits for the
shared model quota to reset between stages; stages were dispatched one at a time partly
so the quota could be checked in between.

Each rejection is followed by a fix commit and a re-check in the room. In stage 2
WI-4 the Author found the burst problem first, the Lead ruled, and the fix landed a
minute before the Reviewer's verdict. All five findings came from the seats' own tests
and measurements (a flaky concurrency test, dashboard state after Refresh, bursts of
concurrent plans against a margin, plans checked by a solver), not from the shipped
checks.

## Measured result

Measured after the run, outside the band, on the unchanged `stage-*/` folders (22 Dec 2026).
Each stage was built from a fresh clone and played four simulated quarters (seeds 101–104,
the last at the largest size) in a container with 2 CPUs and 3 GiB. "Loss removed" is how
much less the service's plans lose than the starting policy the spec describes.

| Stage | Loss removed, mean | Worst quarter | Largest-size quarter | Slowest request |
|---|---|---|---|---|
| 1 | 54.6% | 47.1% | 62.5% | 0.010 s |
| 2 | 63.4% | 59.7% | 62.5% | 0.011 s |
| 3 | 79.2% | 65.9% | 77.6% | 0.040 s |
| 4 | 76.1% | 62.3% | 74.7% | 0.065 s |

None of the 16 quarters broke a rule of the spec. These are our own numbers from the
published simulators, not the official score: four quarters per stage, one client at a
time, so the slowest request is not a load test. The measuring tool was written by the
Checker seat in a separate run by our team; it never entered this room, and no code was
changed because of these results.

## Cost

From `usage.json` (three seats, one model), priced with the harness's own table
(USD per million tokens: input 4, cache write 5, cache read 0.20, output 20):

| Input | Cache write | Cache read | Output | Estimated cost |
|---|---|---|---|---|
| 2,004 | 5,331,820 | 166,568,871 | 1,341,252 | **≈ US$86.81** |

Cache reads dominate: every seat re-reads the room and the repository on every turn.
`usage.json` is per model, not per seat, so we cannot split the cost between seats. The
first, abandoned formal run and the practice runs are not included.

## How the factory catches bad work

- **The Checker decides on its own runs.** Each verdict rests on checks the Reviewer ran
  itself from a fresh clone, plus the clean, no-network container build and start; when
  it relies on a check another seat ran on the same commit, it says so in the verdict.
- **Margins, not limits.** *Done when* states a measured margin under each stated limit, so
  a service that passes at 950 ms on a quiet machine is still rejected.
- **Independent oracles for results.** For planning quality the Reviewer built its own
  check (stage 3: a constraint solver, cross-checked against brute force on small cases)
  and held back simulations the Author never tuned on.
- **Bounded loops.** Two review cycles, then re-plan; three rejections, then mark not done
  and report it — the run cannot stall on one item.

## What we tried that failed

- **A first formal run** (room `Exposure`) stopped in stage 3 when the three seats hit the
  shared model quota; after the reset they did not pick the failed handoff back up. We
  archived it and started a new room and a new repository. That is why the submitted
  room is "run 2", and why stages are now dispatched one at a time.
- **A generic "compare several approaches" rule** for measurable goals (practice run):
  same score on held-out simulations, 1.8× the cost and 1.5× the time. Dropped.
- **Codex seats**: would not start reliably from Band Desktop on our machine; replaced
  by Claude Code seats.
- **Every request paid ~44 ms** in an early practice build (headers and body sent in two
  writes). No seat noticed it; we added a generic rule to measure typical latency, not
  only the slowest request.

## Known gaps and disclosures

- In stage 2, the Reviewer searched the check-report folder and printed a short excerpt of
  a later stage's harness log (one failing test name and part of an error). It reported
  this itself and the Lead forbade using it. Agents also listed folders and saw later
  stages' file names without opening them.
- Stage 3/4 planning: on 501 deliberately adversarial fleets, the Reviewer's solver found
  19 plans that leave out a schedulable set of upgrades, and 177 it could not settle in
  its time limit (183 had nothing to add, 122 were complete). The Lead's final report:
  it knows of no simulated quarter where this happened, but this was logged only for
  stage-3 simulations, not stage 4.
- Stage 2: in our own re-check one request in one simulation (of 8) took over 1 s; 68
  further simulations showed no request over 0.15 s. We measured the host stalling
  263 ms at the same moment in an idle control container, but have not proven the cause.
- Stage 1 has a division by zero that would only be reached about 7,450 days into a run.
- All commits carry the repository's git identity `Express Factory`; which seat did what
  is in `room.json`.

## The dispatch (stage 2 shown)

Stage 1 says "The result repository is empty: this is the first stage." instead of the
"Start from a copy" line. Paths are shortened to `<workspace>` here; the room has them
in full.

```text
You are the lead seat for our factory. Build stage 2 of four, coordinating the other
seats. This message is the whole task for stage 2; each stage is dispatched separately.

Workspace root: <workspace>
Working folder: <workspace>/starfield-buildathon-2026
Track: exposure
Result repository: <workspace>/band-work/result
Check reports: <workspace>/band-work/checks (use a new folder name for each run)

Spec: <workspace>/starfield-buildathon-2026/challenges/exposure/spec/stage-2.md
Build it in: stage-2/ in the result repository.
Start from a copy of stage-1/. Do not change any earlier stage folder.
Do not open the spec, tests or simulator of any later stage. Keep every seat busy within
this stage. The service needs its own Dockerfile, RUN.md and source in its stage folder.

Rules and scoring are in docs/participant-guide.md in the working folder. Build to the
specification, not to the shipped checks: they cover only a small part of it. Have the
reviewer check the stage independently against its whole spec, and post the full
committed revision in the room when the stage is accepted. Work inside the workspace root
only.

Save wall-clock time: run independent work in parallel, such as reviewing while checks
run. Avoid repeating work another seat has already verified. Run one check at a time,
since parallel checks overload the machine and time out.

When the stage is accepted, post your final report for stage 2 and stop.
```
