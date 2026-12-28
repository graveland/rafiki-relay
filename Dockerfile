FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /out/rafiki-relay . && mkdir /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/rafiki-relay /rafiki-relay
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV RELAY_DATABASE=/data/relay.db
VOLUME /data
EXPOSE 8080 9090
HEALTHCHECK CMD ["/rafiki-relay", "healthcheck"]
ENTRYPOINT ["/rafiki-relay"]
