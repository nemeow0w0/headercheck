FROM golang:1.27.4-alpine3.23 AS builder

WORKDIR /app

COPY go.mod ./
COPY go.sum ./
RUN go mod download

COPY main.go ./

EXPOSE 