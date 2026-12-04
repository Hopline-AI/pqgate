FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /pqgate .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source=https://github.com/Hopline-AI/pqgate \
      org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /pqgate /pqgate
ENTRYPOINT ["/pqgate"]
CMD ["run", "-config", "/etc/pqgate/pqgate.yaml"]
