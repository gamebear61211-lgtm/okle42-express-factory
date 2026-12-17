# Exposure, stage 3

Run these from this directory (`stage-3/`). Docker is the only requirement.

## Build and start

```
docker build -t exposure-stage-3 . && docker run -d --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure-stage-3
```

`GET http://localhost:8080/health` returns `200` once the service is ready.
The operations dashboard is at `http://localhost:8080/dashboard`; it asks for the ops token.
`PORT` is the only setting. The service makes no outbound connections.

## Data

All state is in `/data` in the container, and survives `docker kill` followed by
`docker start`.
Every response is written to the journal there before it is sent. Writes are
not synced to the disk one by one, so a crash of the host itself, unlike a kill
of the container, can lose the last seconds.
Removing the container (`docker rm -f exposure-stage-3`) removes it.

## Test

```
docker run --rm --network none -v "$PWD":/src:ro -w /src golang:1.25-alpine sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./...'
```
