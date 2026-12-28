# The VTN as one binary in a distroless image.
#
# Build on the Debian release the runtime image is, so the binary needs no newer glibc than it has.
FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --release --features cli \
 && strip target/release/openadr

FROM gcr.io/distroless/cc-debian12
COPY --from=build /src/target/release/openadr /usr/local/bin/openadr
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/openadr"]
CMD ["vtn"]
