# A Dockerfile that builds only with a named context and a build argument (getnereus/nereus#1614): the context `library`
# is this repository's library/, outside this folder, and TITLE has no default. With either missing, the build fails.
FROM busybox:1.37.0
ARG TITLE
COPY --from=library greeting.txt /www/index.html
RUN test "$(cat /www/index.html)" = "hello from a named context"
RUN test "${TITLE}" = "a title, with = in it"
LABEL org.opencontainers.image.title="${TITLE}"
USER 65534
CMD ["cat", "/www/index.html"]
