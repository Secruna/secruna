#!/bin/sh
set -eu
grep -q forbidden "$1" && exit 2
