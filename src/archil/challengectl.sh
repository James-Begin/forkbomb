#!/bin/sh
# challengectl: restart the arena service after editing its source file.
# SERVICE_FILE, SERVICE_PORT, SERVICE_DIR and SERVICE_LOG come from the target.
ENVFILE="${SERVICE_DIR:-/srv}/service.env"
[ -f "$ENVFILE" ] && . "$ENVFILE"
PIDFILE="${SERVICE_DIR:-/var/run}/service.pid"
LOG="${SERVICE_LOG:-/var/log/vault83/stdout.log}"
case "$1" in
  status)
    curl -fsS -m 2 -H "X-Forkbomb-Judge: 1" "http://127.0.0.1:${SERVICE_PORT}/health" || echo DOWN
    ;;
  logs)
    tail -n "${2:-60}" "$LOG" 2>/dev/null
    ;;
  access)
    tail -n "${2:-40}" "${SERVICE_ACCESS_LOG:-/var/log/vault83/access.log}" 2>/dev/null
    ;;
  restart)
    mkdir -p "$(dirname "$LOG")"
    cd "${SERVICE_DIR:-/srv}" || exit 1
    if [ -n "$SERVICE_BUILD_CMD" ]; then
      if ! sh -c "$SERVICE_BUILD_CMD" >> "$LOG" 2>&1; then
        tail -n 30 "$LOG"
        exit 1
      fi
    fi
    if [ -f "$PIDFILE" ]; then
      oldpid="$(cat "$PIDFILE" 2>/dev/null)"
      [ -n "$oldpid" ] && [ "$oldpid" != "$$" ] && [ "$oldpid" != "$PPID" ] && kill "$oldpid" 2>/dev/null
    fi
    pkill -f "python3 ${SERVICE_FILE}" 2>/dev/null || true
    sleep 0.3
    # setsid exists on Linux; macOS and the local sim backend use plain nohup.
    if command -v setsid >/dev/null 2>&1; then
      setsid nohup python3 "$SERVICE_FILE" >> "$LOG" 2>&1 < /dev/null &
    else
      nohup python3 "$SERVICE_FILE" >> "$LOG" 2>&1 < /dev/null &
    fi
    echo $! > "$PIDFILE"
    for i in $(seq 1 40); do
      curl -fsS -m 1 -H "X-Forkbomb-Judge: 1" "http://127.0.0.1:${SERVICE_PORT}/health" >/dev/null 2>&1 && exit 0
      sleep 0.15
    done
    tail -n 30 "$LOG"
    exit 1
    ;;
  *)
    echo "usage: challengectl status|logs|access [n]|restart"
    ;;
esac
