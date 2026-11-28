FROM alpine:3.20

RUN apk add --no-cache \
    util-linux \
    curl \
    ca-certificates \
    && update-ca-certificates

WORKDIR /scenario

CMD ["sh"]

