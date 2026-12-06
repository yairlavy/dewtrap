# Minimal dewtrap image: the static musl binary from the release job and the licenses, nothing else.
# The release workflow puts the binaries at dist/linux-<arch>/dewtrap; Rust is not compiled here.
# There is no git in the image: `scan` of files works, --staged, --diff and install-hooks do not.
#   docker run --rm -v "$PWD:/src" ghcr.io/yairlavy/dewtrap scan .
FROM scratch
ARG TARGETARCH
COPY --chmod=0555 dist/linux-${TARGETARCH}/dewtrap /usr/local/bin/dewtrap
COPY LICENSE-MIT LICENSE-APACHE /usr/share/doc/dewtrap/
# The distroless "nonroot" uid/gid; scratch has no passwd file, so it is numeric.
USER 65532:65532
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/dewtrap"]
CMD ["scan", "."]
