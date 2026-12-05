FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /quantumcheck .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /quantumcheck /quantumcheck
ENV PORT=8080
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/quantumcheck"]
