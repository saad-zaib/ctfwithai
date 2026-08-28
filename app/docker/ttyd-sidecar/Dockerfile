FROM alpine:3.19

RUN apk add --no-cache ttyd openssh-client bash

# ttyd serves a bash shell on port 7681
EXPOSE 7681

# Default: open a bash shell. Override CMD to connect to a specific container.
CMD ["ttyd", "--writable", "--port", "7681", "--base-path", "/", "bash"]
