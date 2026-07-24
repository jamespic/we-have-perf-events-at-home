We have perf_events at home
===========================

You: Mom, I want PROFILING, can we stop for perf_events?

Mom: Do you think we're made of CAP_PERFMON? No, we've got perf_events at home

perf_events at home: this

What?
-----

This is a super ghetto profiler, for use in uncivilised environments, like AWS Fargate,
where you've got CAP_SYS_PTRACE, but not CAP_PERFMON. It uses ptrace and pointer chasing to
sample stacks, pulls function names from ELF binaries and from the `/tmp/perf-$pid.map` files
perf would use to get function names for JIT-ed code, and uses this to build flamegraphs.

Is it safe to use this in production?
-------------------------------------

No, it's pure slop.

Usage
-----

```
peah [--output=filename | -o filename] [--format flamegraph|raw] [--frequency=freq | -F freq] [--threads | -t] pids...

Arguments:
  -o | --output
    Where to save the results to. For flamegraph format, defaults to flamegraph.svg.
    For raw format, defaults to stdout.

  --format
    Output an SVG flamegraph (default), or just raw samples for use by flamegraph tooling

  --frequency | -F
    How often to sample. Defaults to 97Hz

  --threads | -t
    Also profile threads of the target processes

  pids
    A list of pids to grab stack traces for
  