#!/bin/sh
DIR=$(cd "$(dirname "$0")" && pwd)
cd "$DIR" || exit 1
exec "$DIR/agy-guard" ui --open
