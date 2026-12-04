# `internal/platform/schedule`

Optional per-user sync jobs (guard-runtime §2.7). Imports only the standard library.
The CLI supplies the executable, state directory, user home and command runner.
Tests replace the runner; they never register a real operating-system job.
