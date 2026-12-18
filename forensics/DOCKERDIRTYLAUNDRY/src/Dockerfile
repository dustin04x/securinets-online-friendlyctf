FROM busybox:1.36.1

WORKDIR /opt/app

COPY app/ /opt/app/

COPY secrets/runtime.env /opt/app/config/runtime.env

RUN rm -f /opt/app/config/runtime.env

CMD ["/bin/sh", "-c", "echo deployment healthy"]
