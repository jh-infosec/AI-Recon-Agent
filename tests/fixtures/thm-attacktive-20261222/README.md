# THM Attacktive Directory, 2026-12-22

Terminal output of a v1.6.1 run against a Windows domain controller. Model
cost $0.08 over 7 turns. 11 of 18 checks, 7 open ports UNCOVERED.

It's the first live run where the coverage check sent an early finish back.
The agent then fuzzed the hostname it had skipped and stopped without calling
`finish_session` again, so the report had no summary. v1.6.2 fixes that.
