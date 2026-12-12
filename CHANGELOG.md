# Changelog

Each release's notes are its section here, under its version number.

## 1.0.0

The first release.

What operators and members will notice:

- A banned member's scheduled announcements are not published.
- Locked or archived threads refuse edits, poll votes and form answers. Locked forum posts refuse edits to their body.
- Each member may have at most 500 threads in a channel, archived threads included.
- A search word of one letter or digit matches whole words only.
- Hub actions over a busy link show the rate-limit message instead of "host offline".
- Database calls time out after 120 seconds by default. Operators can override it in the database options.
- The backup script reads `SYNAPSYS_APOPTOSIS` the way the server does (`on`, `1`, `true`) and accepts any spelling
  of `BACKUP_DIR`. Backups hold regular files only. Restore refuses archives with unexpected files.
- `docker compose stop` and `systemctl stop` shut the server down in order, as `/shutdown 0` does.
- Upgrade note: on a server upgraded from a database before 1.0, accounts that have not signed in since before
  protocol 53 still convert on their next sign-in.
