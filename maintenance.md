# Maintenance

How to check FolderFacts every couple of months.

Last checked: not yet

## What can go stale

* The action versions in `.github/workflows`: `actions/checkout@v7` and `actions/setup-python@v7`. GitHub retires old ones, and then no workflow runs.
* The `ubuntu-24.04` runner in `checks.yml`. It's pinned because newer Ubuntu runners don't have Python 3.8. When GitHub retires it, that check can't start. The other runners are `-latest`, so they move along by themselves.
* Python 3.8 as the oldest supported version. When `setup-python` drops it, both 3.8 checks fail.
* The lists of file formats near the top of `folder-facts.py`: `MAGIC`, `EXT_KINDS` and `SAFE_EXTS`. A format that's missing shows up as plain binary, and its extension gets hidden by `--anonymize`.
* `tools/release_notes.sh`. It reads the header format from Better Changelogs, so if that changes, releases fail.

## Every couple of months

1. Run the tests: `python3 -m unittest discover -s tests`. The last line should say `OK`.
2. Check the last run on GitHub: `gh run list --workflow checks.yml --limit 1`. You want to see `success`, and no warnings about old actions when you open it.
3. Look up the newest checkout: `git ls-remote --tags --refs https://github.com/actions/checkout | sed 's|.*/||' | grep -E '^v[0-9]+$' | sort -V | tail -n 1`. It should be the version in both workflow files.
4. Do the same for setup-python: `git ls-remote --tags --refs https://github.com/actions/setup-python | sed 's|.*/||' | grep -E '^v[0-9]+$' | sort -V | tail -n 1`. It should be the version in `checks.yml`.
5. Check the runner list at https://github.com/actions/runner-images. `ubuntu-24.04` should still be in the table, without a note that it's going away.
6. Scan a big folder of ordinary files: `python3 folder-facts.py /usr/share --format md -o /tmp/`
7. Read "Extension does not match content" in `/tmp/share_report.md`. There should only be a handful, and they should all be real. I got 3 out of 45,632 files.
8. Change the "Last checked" date at the top.

## If something is wrong

* A test fails after a Python update: the name of the test says which part broke, and each test file covers one feature. Fix that part of the script.
* An action has a newer version: read its release notes for breaking changes, then change the number in the workflow files.
* `ubuntu-24.04` or Python 3.8 is gone: raise the oldest Python in `checks.yml` to one GitHub still has, then change it in `README.md` and at the top of `folder-facts.py`.
* Good files are flagged as mismatches: add the format to `MAGIC` and `EXT_KINDS`, and a line to `tests/test_mismatches.py`.
* The Release workflow fails: the error in the run says what to fix. Nothing is attached until every check has passed.

## When you change something

1. Run the tests: `python3 -m unittest discover -s tests`
2. If the layout of the JSON report changed, raise `SCHEMA_VERSION` in `folder-facts.py`.
3. If an option changed, update the table in `README.md`. A test fails if the two don't match.
4. Add an entry to `CHANGELOG.md`.
