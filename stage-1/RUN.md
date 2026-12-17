# Exposure, stage 1

Run these from this directory (`stage-1/`). Docker is the only requirement.

## Build and start

```
docker build -t exposure-stage-1 . && docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
```

`GET http://localhost:8080/health` returns `200` once the service is ready.
`PORT` is the only setting. The service makes no outbound connections.

## Data

All state is in `/data` in the container, and survives `docker kill` followed by
`docker start`.
Removing the container (`docker rm -f exposure-stage-1`) removes it.

## Test

```
docker run --rm --network none -v "$PWD":/src:ro -w /src golang:1.25-alpine sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test ./...'
```
