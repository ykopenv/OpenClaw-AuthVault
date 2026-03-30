FROM alpine:3.20
RUN adduser -D -u 10001 authvault
USER authvault
WORKDIR /app
COPY authvault /app/authvault
ENTRYPOINT ["/app/authvault"]
