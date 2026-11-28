#!/bin/sh
set -e

if [ "$#" -gt 0 ] && [ "${1#-}" = "$1" ]; then
    exec girust "$@"
fi

if [ ! -f "$GIRUST_DATA_DIR/.admin_token" ]; then
    girust admin init --data-dir "$GIRUST_DATA_DIR" --non-interactive
fi

set -- serve --data-dir "$GIRUST_DATA_DIR" --host 0.0.0.0 --port "$GIRUST_PORT" "$@"

if [ -n "$GIRUST_PUBLIC_BASE_URL" ]; then
    set -- "$@" --public-base-url "$GIRUST_PUBLIC_BASE_URL"
fi

exec girust "$@"
