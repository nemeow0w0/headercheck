FROM golang:1.27.4-alpine3.23 AS builder

WORKDIR /app

COPY go.mod ./
RUN go mod download

COPY main.go ./
RUN CGO_ENABLED=0 go build -o /out/worker .


FROM gcr.io/distroless/static-debian13:nonroot

COPY --from=builder /out/worker /worker
USER 65532:65532
ENTRYPOINT [ "/worker" ]