#!/bin/sh
# Load the generated intel file in Zeek and replay the test traffic. Needs zeek on PATH.
# Usage: tests/run_zeek.sh <pcap>   (from tests/make_zeek_inputs.py)
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); pcap=$(realpath "$1")
work=$(mktemp -d); cd "$work"
cat > local.zeek <<Z
@load base/frameworks/intel
@load policy/frameworks/intel/seen
@load policy/frameworks/intel/do_notice
redef Site::local_nets += { 10.0.0.0/8 };
redef Intel::read_files = { "$here/feeds/sds_intel.dat" };
redef exit_only_after_terminate = F;
Z
zeek -C -r "$pcap" ./local.zeek 2>&1 | tee zeek.err
if grep -iE "error|fatal" zeek.err; then exit 2; fi
if [ -s reporter.log ] && grep -q "Reporter::ERROR" reporter.log; then cat reporter.log; exit 2; fi
echo "Zeek: intel file with $(($(wc -l < "$here/feeds/sds_intel.dat") - 1)) rows loaded, no errors"
