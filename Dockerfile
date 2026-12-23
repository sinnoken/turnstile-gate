# Minimal image (scratch), suited to environments with little storage such as RouterOS containers
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH TARGETVARIANT
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod main.go ./
COPY fonts/ fonts/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
    go build -trimpath -ldflags="-s -w" -o /gate .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /gate /gate
# The binary embeds the heading font; the OFL requires shipping its license
COPY --from=build /src/fonts/OFL.txt /licenses/fonts-OFL.txt
USER 65534
# For routers and other low-memory hosts; override with the environment variable if needed
ENV GOMEMLIMIT=48MiB
EXPOSE 8443
ENTRYPOINT ["/gate"]
