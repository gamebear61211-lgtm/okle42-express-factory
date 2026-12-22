# Express Factory — Dark Factory Hackathon, Exposure track

**Team:** Okle42
**Track:** exposure
**Stages reached:** 1, 2, 3, 4

Three Band Desktop seats — a Planner (Express Lead), a Builder (Express Author) and a
Checker (Express Reviewer) — built the Exposure service in one room, stage by stage. The
only human input in the submitted run is the four stage dispatches (one fixed template;
only the stage number and the starting-folder line change). No human wrote, edited or approved code.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, setup, design choices, costs, how it catches bad work, what failed |
| `mandates/` | One mandate per seat, named after the seat as the room shows it |
| `room.json` | The full room session, downloaded from the Band console, unchanged |
| `usage.json` | Tokens the three seats used, per model |
| `stage-1/` … `stage-4/` | One complete service per stage: `Dockerfile`, `RUN.md`, Go source and tests |

Each stage folder is self-contained; start with its `RUN.md`. Every stage builds and
serves from a clean container with no outbound network, and its tests run with
`--network none`.

## Result at a glance

Against the starting policy in each spec, the service's plans removed 54.6%, 63.4%, 79.2%
and 76.1% of the loss in stages 1 to 4 (our own measurement, mean of four simulated
quarters per stage, no rule broken). Method and limits: `FACTORY.md`, "Measured result".

## Run

```sh
cd stage-4
docker build -t exposure-stage-4 . && docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
curl -s localhost:8080/health
```

The operations dashboard (stage 2 on) is served by the same container; see each
stage's `RUN.md`.

## Commit history

All 33 commits under `stage-*/` were made by the seats during the run. The result
repository's local git identity is `Express Factory`, so every commit carries that
author; which seat wrote what is in `room.json`. History was never amended, rebased or
squashed. Files outside `stage-*/` (this README, `FACTORY.md`, `mandates/`, `room.json`,
`usage.json`) were added by the team after the run.
