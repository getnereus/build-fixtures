# The build reef's scene app (getnereus/nereus#1067): the smallest HTTP server, so a build pulls little. /cgi-bin/fail
# answers 500 on purpose, for the scene's share of 5xx at the edge (getnereus/nereus#2308).
FROM busybox:1.37.0
COPY index.html /www/index.html
COPY cgi-bin/fail /www/cgi-bin/fail
EXPOSE 8080
USER 65534
CMD ["httpd", "-f", "-v", "-p", "8080", "-h", "/www"]
