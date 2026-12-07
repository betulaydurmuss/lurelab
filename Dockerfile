FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/lurelab ./cmd/lurelab

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/lurelab /usr/local/bin/lurelab
USER nonroot:nonroot
EXPOSE 8744
ENTRYPOINT ["/usr/local/bin/lurelab"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8744", "-listen-any"]
