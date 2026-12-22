# THM VulnNet: Internal, 2026-12-22

Terminal output from the first live run of v1.5.2, and of the checks done by
hand afterwards. Model cost $0.05 over 5 turns, the first run on Sonnet 5.5.

- `run-v1.5.2.txt`: the agent scanned nmap's top 1000 ports and reported 6 of
  7 checks, with rsync UNCOVERED. That part worked as designed.
- `by-hand.txt`: an all-ports scan took 70 seconds and found two services the
  agent never saw, Redis on 6379 and Java RMI on 42929. Neither the summary
  nor the coverage section said that any ports had been left out.

- `run-v1.6.0.txt`: the rerun. 8 of 10, with Redis and Java RMI UNCOVERED. The
  summary wrongly says the box was redeployed, which v1.6.1 fixes.

These are pasted terminal output, not tool XML, so tabs may have become
spaces. The box is redeployed on a new address each time.
