# THM Kenobi, 2026-11-27

Recon report from the first TryHackMe run, recorded on v1.4.2. Model cost
$0.10 over 4 turns.

Kept as it was written, including what v1.5.0 fixed:

- `coverage` says 4 of 4. FTP (21), rpcbind (111) and NFS (2049) were open and
  never examined, because the gate had no rule for them.
- The `run_smb_enum` step's `parsed` has `anonymous_login: false` and gives the
  `anonymous` share the IPC$ row as its comment. Its `stdout` is the real
  smbclient and rpcclient output, which the tests parse again with the fixed
  parser.
- `platform` says `homelab`. That was a mistake in the allowlist on the day;
  this is a TryHackMe machine.

The target address is a THM VPN address that has been reassigned since.
