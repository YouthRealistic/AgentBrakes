# Changelog

## 1.1.0

- The guard stops more ways of running a download without reading it: `bash < <(curl ...)`, `bash -x < <(curl ...)`,
  `python3 <(curl ...)`, `curl ... | sh /dev/stdin`, `curl ... | sh -s stable` and `sh -se`. A local script that only
  reads downloaded data still passes. Eleven new bench samples.
- Bench: 602 samples (343 to stop, 259 to pass). Comparison measured again on 328 shared samples.
- The self-tests run on GitHub for every push: Linux (Python 3.9 and 3.12), macOS and Windows. On Windows, a test that
  needs git to keep symbolic links is skipped and says so.
- README: install and remove commands on the first screen, a row of badges, how the guard behaves in each Claude Code
  permission mode. `SECURITY.md` says how to report a way around the gates.

## 1.0.0

First public release: commit gates (secret scan, message format, file size ceiling, all approved by you), the agent
guard (55 rules), the installer with `--dry-run` and `--uninstall`, an open bench, and a comparison with three other
guards.
