# Linux privilege escalation

Reading a box you already have a login on. Back to the [README](../README.md).

## How it works

The agent never logs in to anything. Once you have a shell on a box, this part
helps you read it. Run from your own machine, nothing is saved on the target:

```bash
mkdir -p logs
ssh user@TARGET 'sh -s' < foothold.sh > logs/box.txt
python privesc.py logs/box.txt
```

To see it work first: `python privesc.py tests/fixtures/privesc/weak-ubuntu2204.txt`

`foothold.sh` is plain `sh`, only reads, and hides every password it comes
across. It does leave a trace: asking sudo for your rights is logged.
`privesc.py` runs offline, needs no API key and costs nothing. Each finding says
why it matters, how to fix it and what to study, and leaves the how to you.

If sudo wants a password you know, run `sudo -l` yourself and paste the output at
the end of the file. Anything that couldn't be checked is listed as not checked.
It also spots the anacron package that shipped with a backdoor (CVE-2026-159651).
It skips library and test folders when it looks for passwords and keys.
Only use it where you're allowed to test, and check the rules before using it in
an exam.
