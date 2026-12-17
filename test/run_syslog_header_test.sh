#!/usr/bin/env bash
# Runs the offline syslog header test for logger.vsp and checks every captured frame against
# the RFC 5424 header regex (the same shape the collector's strict rfc5424 parser needs).
# Usage (from anywhere):  test/run_syslog_header_test.sh
set -u
cd "$(dirname "$0")/.."

LUA=${LUA:-lua5.4}
frames=$(mktemp)
trap 'rm -f "$frames"' EXIT

"$LUA" test/syslog_header_test.lua logger.vsp "$frames"
lua_status=$?

echo
echo "== RFC 5424 header regex on every captured frame"
LC_ALL=C perl -ne '
  BEGIN { $n = 0; $bad = 0 }
  $n++;
  (my $show = $_) =~ s/([^\x20-\x7e])/sprintf("\\x%02X", ord $1)/ge;
  if (/^<\d{1,3}>1 (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]\d\d:\d\d)|-) [\x21-\x7e]{1,255} [\x21-\x7e]{1,48} \S+ \S+ (-|\[.*?\])/) {
    print "  ok   $show\n";
  } else {
    $bad++; print "  FAIL $show\n";
  }
  END { print "\n$n frames, $bad failed the regex\n"; exit($bad ? 1 : 0) }
' "$frames"
regex_status=$?

[ $lua_status -eq 0 ] && [ $regex_status -eq 0 ]
