#!/bin/sh
# macOS: double-click this file in Finder to build, install and open ircollect.
cd "$(dirname "$0")" || exit 1
./install.sh "$@"
status=$?
printf '\nPress Return to close this window.'; read -r _
exit $status
