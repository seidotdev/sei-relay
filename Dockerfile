# A static program on an empty image. It builds natively on each platform.
FROM rust:1.91-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p sei-relay && mkdir /state

# `--target program --output dist` gives only the program and its licenses.
FROM scratch AS program
COPY --from=build /src/target/release/sei-relay /src/LICENSE /src/LICENSE-APACHE /src/NOTICE /

FROM program
COPY --from=build --chown=65532:65532 /state /state
USER 65532:65532
ENTRYPOINT ["/sei-relay"]
