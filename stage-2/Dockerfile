FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod *.go ./
COPY dashboard ./dashboard
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /exposure .

FROM gcr.io/distroless/static-debian12
COPY --from=build /exposure /exposure
# The service's state. It is in the container's own filesystem, so it outlives
# docker kill, stop and restart of the container.
WORKDIR /data
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/exposure"]
